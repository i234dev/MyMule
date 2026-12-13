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

// PublishName sends signed metadata only to explicitly configured indexes.
func (n *Node) PublishName(ctx context.Context, root filehash.Digest) error {
	info := n.uploads.Info(root)
	if info == nil {
		return errors.New("ed3k: file not shared")
	}
	record := &wire.Record{File: info, Expires: uint64(time.Now().Add(24 * time.Hour).Unix())}
	var failures []error
	for _, word := range publicationWords(info.Name) {
		for _, c := range n.config.Indexes {
			for level := uint8(0); level <= 15; level++ {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				target := kad.KeywordTarget(word, level)
				envelope, err := kad.SignRecord(n.key, wire.Kind_KEYWORD, target, level, record)
				if err != nil {
					return err
				}
				a, err := n.index(ctx, c, &wire.KadRequest{Target: target[:], Kind: wire.Kind_KEYWORD, Level: uint32(level), Store: &wire.Store{Files: []*wire.Signed{envelope}}})
				if err != nil {
					failures = append(failures, err)
					break
				}
				if len(a.Results) == 0 || len(a.Results) == 1 && (a.Results[0] == wire.StoreResult_STORED || a.Results[0] == wire.StoreResult_OLDER) {
					break
				}
				if len(a.Results) == 1 && a.Results[0] == wire.StoreResult_FULL && level < 15 {
					continue
				}
				failures = append(failures, errors.New("ed3k: keyword declined"))
				break
			}
		}
	}
	return errors.Join(failures...)
}

// Search returns verified keyword claims. Sizes and aliases still require
// verification against file contents. Bound paging and deduplicate by root.
func (n *Node) Search(ctx context.Context, text string) ([]*wire.FileInfo, error) {
	words, _ := kad.Words(text)
	keywords := publicationWords(text)
	if len(text) > 255 || len(words) > 64 || len(keywords) == 0 {
		return nil, protocol.ErrMalformed
	}
	word := keywords[0]
	for _, w := range keywords[1:] {
		if len(w) > len(word) {
			word = w
		}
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
	for _, c := range n.config.Indexes {
		for level := uint8(0); level <= 15 && len(results) < 100; level++ {
			target := kad.KeywordTarget(word, level)
			q := &wire.Query{All: words}
			r := &wire.KadRequest{Target: target[:], Kind: wire.Kind_KEYWORD, Level: uint32(level), Search: q}
			spill := false
			for page := 0; page < 4; page++ {
				a, err := n.index(ctx, c, r)
				if err != nil {
					failures = append(failures, err)
					break
				}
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
	if len(n.config.Indexes) == 0 {
		target := kad.KeywordTarget(word, 0)
		for _, v6 := range []bool{false, true} {
			hits, err := n.Lookup(ctx, &wire.KadRequest{Kind: wire.Kind_KEYWORD, Target: target[:], Search: &wire.Query{All: words}}, v6, nil)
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
