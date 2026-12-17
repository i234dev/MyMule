package kad

import (
	"context"
	"net"
	"slices"
	"testing"
	"time"

	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// sessionPair returns a dialled session and the server node serving it.
func sessionPair(t *testing.T, config Config, hello *wire.Hello, requests int) (*protocol.Session, *Node) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	server, key := testTransport(t)
	client, _ := testTransport(t)
	listener, err := protocol.Listen(server, hello)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	dialed, err := protocol.Dial(ctx, client, listener.Addr().(*net.UDPAddr), key.NodeID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	config.ID = key.NodeID()
	config.Named = true
	node := NewNode(config)
	go func() {
		for range requests {
			if incoming.ServeOne(ctx, node.Handler(incoming)) != nil {
				return
			}
		}
	}()
	return dialed, node
}

// Review K6: a record of another kind gets its own REJECTED entry, so the
// entries of later records and of also targets do not shift.
func TestStoreAnswersEveryRecord(t *testing.T) {
	dialed, _ := sessionPair(t, Config{Index: true}, &wire.Hello{Caps: 4, Nat: 1}, 1)
	target, other := ID{1}, ID{2}
	store := &wire.Store{
		Source: &wire.Peer{},
		Files:  []*wire.Signed{{Body: []byte{8, 1}}},
		Also:   other[:],
	}
	answer := new(wire.KadAnswer)
	if err := dialed.Request(t.Context(), &wire.KadRequest{Target: target[:], Kind: wire.Kind_SOURCE, Store: store}, answer, true); err != nil {
		t.Fatal(err)
	}
	want := []wire.StoreResult{wire.StoreResult_STORED, wire.StoreResult_REJECTED, wire.StoreResult_STORED}
	if !slices.Equal(answer.Results, want) {
		t.Fatalf("results %v, want %v", answer.Results, want)
	}
}
