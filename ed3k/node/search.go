package node

import (
	"context"
	"errors"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/filehash"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// publicationWords applies the publisher policy in §10.1 after normalization.
func publicationWords(name string) []string {
	words := kad.Keywords(name)
	if slices.ContainsFunc(words, func(w string) bool { return len(w) >= 3 }) {
		words = slices.DeleteFunc(words, func(w string) bool { return len(w) < 3 })
	}
	return words[:min(len(words), 40)]
}

// sevenDaySwitch is when publishers move from 24 h to 7-day keyword records
// (§10.3 7-day switch, §16); storing nodes accept 7 days already.
var sevenDaySwitch = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

// keywordExpiry is the lifetime a publisher signs for a keyword record.
func keywordExpiry(now time.Time) time.Duration {
	if now.Before(sevenDaySwitch) {
		return 24 * time.Hour
	}
	return 7 * 24 * time.Hour
}

// PublishName stores the file's signed keyword records at the index node in
// use (§11). Levels move down on FULL at that index node; after it became
// unreachable the remaining keywords go to the next usable one, never by a
// redial inside the back-off (review K3, K13).
func (n *Node) PublishName(ctx context.Context, root filehash.Digest) error {
	info := n.uploads.Info(root)
	if info == nil {
		return errors.New("ed3k: file not shared")
	}
	if len(n.config.Indexes) == 0 {
		return ErrNoIndex
	}
	now := time.Now()
	record := &wire.Record{File: info, Expires: uint64(now.Add(keywordExpiry(now)).Unix())}
	var failures []error
	for _, word := range publicationWords(info.Name) {
		err := n.publishKeyword(ctx, word, record)
		if err != nil {
			failures = append(failures, err)
		}
		if errors.Is(err, ErrNoIndex) || ctx.Err() != nil {
			break
		}
	}
	return errors.Join(failures...)
}

func (n *Node) publishKeyword(ctx context.Context, word string, record *wire.Record) error {
	request := func(level uint8) (*wire.KadRequest, error) {
		target := kad.KeywordTarget(word, level)
		envelope, err := kad.SignRecord(n.key, wire.Kind_KEYWORD, target, level, record)
		if err != nil {
			return nil, err
		}
		return &wire.KadRequest{Target: target[:], Kind: wire.Kind_KEYWORD, Level: uint32(level), Store: &wire.Store{Files: []*wire.Signed{envelope}}}, nil
	}
	r, err := request(0)
	if err != nil {
		return err
	}
	a, c, err := n.indexRequest(ctx, r)
	for level := uint8(0); ; {
		if err != nil {
			return err
		}
		if len(a.Results) == 0 || len(a.Results) == 1 && (a.Results[0] == wire.StoreResult_STORED || a.Results[0] == wire.StoreResult_OLDER) {
			return nil
		}
		if len(a.Results) != 1 || a.Results[0] != wire.StoreResult_FULL || level == 15 {
			return errors.New("ed3k: keyword declined")
		}
		level++
		if r, err = request(level); err != nil {
			return err
		}
		a, err = n.index(ctx, c, r)
	}
}

// searchTerms derives the keyword search of §10.3: the target from the
// longest word of 3 bytes or more (the first if equally long), from a 2-byte
// word only if there is no longer one; the other words go in `all`.
func searchTerms(text string) (target string, all []string, ok bool) {
	words, _ := kad.Words(text)
	at := -1
	for i, w := range words {
		if len(w) >= 2 && (at < 0 || len(w) > len(words[at])) {
			at = i
		}
	}
	if at < 0 {
		return "", nil, false
	}
	for i, w := range words {
		if i != at {
			all = append(all, w)
		}
	}
	return words[at], all, true
}

// Search returns verified keyword claims. Sizes and aliases still require
// verification against file contents. Bound paging and deduplicate by root.
// It asks the index node in use; Kad is the fallback (§10.5).
func (n *Node) Search(ctx context.Context, text string) ([]*wire.FileInfo, error) {
	word, others, ok := searchTerms(text)
	if len(text) > 255 || len(others) > 64 || !ok {
		return nil, protocol.ErrMalformed
	}
	results := make([]*wire.FileInfo, 0)
	seen := map[filehash.Digest]bool{}
	add := func(a *wire.KadAnswer) {
		for _, signed := range a.Files {
			var body wire.Record
			if proto.Unmarshal(signed.Body, &body) != nil || len(body.GetFile().GetRoot()) != 32 {
				continue
			}
			root := filehash.Digest(body.File.Root)
			if seen[root] || len(results) >= 100 {
				continue
			}
			seen[root] = true
			results = append(results, body.File)
		}
	}
	var failures []error
	answered := false
	if len(n.config.Indexes) > 0 {
		var c kad.Contact
	levels:
		for level := uint8(0); level <= 15 && len(results) < 100; level++ {
			target := kad.KeywordTarget(word, level)
			q := &wire.Query{All: others}
			r := &wire.KadRequest{Target: target[:], Kind: wire.Kind_KEYWORD, Level: uint32(level), Search: q}
			spill := false
			for page := 0; page < 4; page++ {
				var a *wire.KadAnswer
				var err error
				if level == 0 && page == 0 {
					a, c, err = n.indexRequest(ctx, r)
				} else {
					a, err = n.index(ctx, c, r)
				}
				if err != nil {
					failures = append(failures, err)
					break levels
				}
				answered = true
				add(a)
				spill = a.Spill
				if !a.More || len(a.Files) == 0 || len(results) >= 100 {
					break
				}
				q.Offset += uint32(len(a.Files))
			}
			if !spill {
				break
			}
		}
	}
	if !answered {
		target := kad.KeywordTarget(word, 0)
		for _, v6 := range []bool{false, true} {
			hits, err := n.Lookup(ctx, &wire.KadRequest{Kind: wire.Kind_KEYWORD, Target: target[:], Search: &wire.Query{All: others}}, v6, nil)
			if err != nil {
				failures = append(failures, err)
			}
			for _, hit := range hits {
				add(hit.Answer)
			}
		}
	}
	if len(results) == 0 {
		return results, errors.Join(failures...)
	}
	return results, nil
}
