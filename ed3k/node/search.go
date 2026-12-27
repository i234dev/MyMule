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

// keywordExpiry is the lifetime a publisher signs for a keyword record: 7
// days, the default and the most (§10.3 7-day records).
const keywordExpiry = 7 * 24 * time.Hour

// nameDue is when one keyword record of a file is stored next. A renewal
// may be taken by the last round before it (§10.3 7-day records); a retry
// waits for its time.
type nameDue struct {
	at    time.Time
	renew bool
}

// keywordBusyWait is the retry of a keyword record answered BUSY (§10.8
// Publisher: neither stored nor refused, offered again after 10 min).
const keywordBusyWait = 10 * time.Minute

// PublishName stores the file's signed keyword records at the index node in
// use (§11). Levels move down on FULL at that index node; after it became
// unreachable the remaining keywords go to the next usable one, never by a
// redial inside the back-off (review K3, K13). A record answered other than
// STORED is no failure of the file (review K21): only an index node that
// could not be used, or another error, is returned.
func (n *Node) PublishName(ctx context.Context, root filehash.Digest) error {
	_, err := n.publishNames(ctx, root, func(string) bool { return true })
	return err
}

// publishNames stores the keyword records of root whose word is due and
// returns when each word that got an answer is stored next: a renewal 2 h
// before expires after STORED or OLDER, and after a refusal (offered again at
// the next refresh, §10.8); 10 min after a BUSY result; after retry_after
// (60 s without) when the index node answered Error{BUSY} (§11).
func (n *Node) publishNames(ctx context.Context, root filehash.Digest, due func(word string) bool) (map[string]nameDue, error) {
	info := n.uploads.Info(root)
	if info == nil {
		return nil, errors.New("ed3k: file not shared")
	}
	if len(n.config.Indexes) == 0 {
		return nil, ErrNoIndex
	}
	now := time.Now()
	expiry := keywordExpiry
	record := &wire.Record{File: info, Expires: uint64(now.Add(expiry).Unix())}
	next := make(map[string]nameDue)
	var failures []error
	for _, word := range publicationWords(info.Name) {
		if !due(word) {
			continue
		}
		result, err := n.publishKeyword(ctx, word, record)
		done := time.Now()
		var remote *protocol.RemoteError
		var busy *kad.IndexBusyError
		switch {
		case err == nil && result == wire.StoreResult_BUSY:
			next[word] = nameDue{at: done.Add(keywordBusyWait)}
		case err == nil, errors.Is(err, kad.ErrIndexNotResponsible):
			next[word] = nameDue{at: now.Add(expiry - 2*time.Hour), renew: true}
		case errors.As(err, &busy):
			next[word] = nameDue{at: busy.Until}
		case errors.As(err, &remote) && remote.Code == wire.Error_BUSY:
			next[word] = nameDue{at: done.Add(remote.RetryDelay(0))}
		default:
			failures = append(failures, err)
		}
		if errors.Is(err, ErrNoIndex) || ctx.Err() != nil {
			break
		}
	}
	return next, errors.Join(failures...)
}

// publishKeyword stores one keyword record and returns its result, after
// moving down the levels on FULL at the index node in use.
func (n *Node) publishKeyword(ctx context.Context, word string, record *wire.Record) (wire.StoreResult, error) {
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
		return 0, err
	}
	a, c, err := n.indexRequest(ctx, r)
	for level := uint8(0); ; {
		if err != nil {
			return 0, err
		}
		result := wire.StoreResult_STORED
		if len(a.Results) > 0 {
			result = a.Results[0]
		}
		if result != wire.StoreResult_FULL || level == 15 {
			return result, nil
		}
		level++
		if r, err = request(level); err != nil {
			return 0, err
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

// kadFallbackHits is how many hits from the index node make a search skip
// Kad: fewer, and Kad is asked too. When a search also asks Kad is local
// policy (§11 Kad always); publishing there always happens (Advertise).
const kadFallbackHits = 10

// Search returns verified keyword claims. Sizes and aliases still require
// verification against file contents. Bound paging and deduplicate by root.
// It asks the index node in use, and Kad when that gives fewer than
// kadFallbackHits hits.
//
// A publisher may not have stored a file under each of its words (yet), so a
// search of several words that finds nothing is made again under the next
// longest one.
func (n *Node) Search(ctx context.Context, text string) ([]*wire.FileInfo, error) {
	word, others, ok := searchTerms(text)
	if len(text) > 255 || len(others) > 64 || !ok {
		return nil, protocol.ErrMalformed
	}
	results, err := n.searchWord(ctx, word, others)
	if len(results) > 0 || ctx.Err() != nil {
		return results, err
	}
	next, rest := nextWord(word, others)
	if next == "" {
		return results, err
	}
	more, again := n.searchWord(ctx, next, rest)
	if len(more) == 0 {
		again = errors.Join(err, again)
	}
	return more, again
}

// nextWord returns the longest of others to search under instead of word, and
// the words the names must then have besides; empty when there is none.
func nextWord(word string, others []string) (next string, rest []string) {
	for _, w := range others {
		if len(w) >= 2 && len(w) > len(next) {
			next = w
		}
	}
	rest = []string{word}
	for _, w := range others {
		if w != next {
			rest = append(rest, w)
		}
	}
	return next, rest
}

// searchWord finds the files stored under word whose names have the others.
func (n *Node) searchWord(ctx context.Context, word string, others []string) ([]*wire.FileInfo, error) {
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
				var raw int
				var err error
				if level == 0 && page == 0 {
					a, c, raw, err = n.indexRequestPage(ctx, r)
				} else {
					a, raw, err = n.indexPage(ctx, c, r)
				}
				if err != nil {
					failures = append(failures, err)
					break levels
				}
				answered = true
				add(a)
				spill = a.Spill
				if !a.More || raw == 0 || len(results) >= 100 {
					break
				}
				// offset counts the records as the index node sent them,
				// those dropped here included (§10.3, review K30).
				q.Offset += uint32(raw)
			}
			if !spill {
				break
			}
		}
	}
	// Kad is asked when no index node answered, and when the one that did
	// gave few hits (§11 Kad always). An index node has what was
	// published there, Kad what was published in Kad (§11 What a searcher
	// sees), so a file published only in Kad is still found (review router
	// b).
	if !answered || len(results) < kadFallbackHits {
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
