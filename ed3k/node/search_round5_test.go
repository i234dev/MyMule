package node

import (
	"bytes"
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/filehash"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/transfer"
)

// Review router b: an index node answering with few hits does not hide a
// file published only in Kad (§10.5, §11 What a searcher sees).
func TestSearchAsksKadAfterIndex(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	routers := kadNetwork(t, ctx, 6)
	publisher, _ := leafNode(t, ctx, Config{PublishNames: true}, routers)
	file, err := transfer.IndexFile(bytes.NewReader([]byte("only in kad")), 11, "kadonly sample.bin")
	if err != nil {
		t.Fatal(err)
	}
	publisher.Share(file)
	defer func(old time.Duration) { publishSpread = old }(publishSpread)
	publishSpread = 0
	newKadPublisher(publisher, []filehash.Digest{file.Root()}, func(err error) { t.Log(err) }, time.Now()).step(ctx)
	index, served := fakeIndexNode(t, func(*wire.KadRequest) (proto.Message, error) { return &wire.KadAnswer{Responsible: true}, nil })
	client, _ := leafNode(t, ctx, Config{}, routers[:1])
	client.config.Indexes = []kad.Contact{index}
	hits, err := client.Search(ctx, "kadonly")
	if served.Load() == 0 || err != nil || len(hits) != 1 || filehash.Digest(hits[0].Root) != file.Root() {
		t.Fatal("search", served.Load(), hits, err)
	}
}
