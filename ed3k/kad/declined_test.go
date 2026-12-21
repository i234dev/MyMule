package kad

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// Review 4 scope gap, §10.3: a ROUTER answers a version-1 kind of an
// extension it does not implement as responsible and declines its records;
// an index node without ROUTER answers it as not responsible (§11).
func TestExtensionKindDeclined(t *testing.T) {
	for _, index := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		server, key := testTransport(t)
		client, _ := testTransport(t)
		caps := uint64(1)
		if index {
			caps = 4
		}
		listener, err := protocol.Listen(server, &wire.Hello{Caps: caps, Nat: 1})
		if err != nil {
			t.Fatal(err)
		}
		dialed, err := protocol.Dial(ctx, client, listener.Addr().(*net.UDPAddr), key.NodeID(), nil)
		if err != nil {
			t.Fatal(err)
		}
		incoming, err := listener.Accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		own, _ := endpoint.UDP(listener.Addr())
		node := NewNode(Config{ID: key.NodeID(), Named: true, Index: index, Address4: own})
		node.SetRouter(func(bool) bool { return !index })
		go func() {
			for ctx.Err() == nil && incoming.ServeOne(ctx, node.Handler(incoming)) == nil {
			}
		}()
		target := ID{9, 8, 7}
		signed := &wire.Signed{Body: []byte{8, 1}, Sigs: []*wire.Signature{{Alg: 1, Sig: make([]byte, 64)}}}
		requests := []*wire.KadRequest{
			{Target: target[:], Kind: wire.Kind_HEAD, Store: &wire.Store{Head: signed}},
			{Target: target[:], Kind: wire.Kind_ALIAS, Store: &wire.Store{Aliases: []*wire.Signed{signed, signed}}},
			{Target: target[:], Kind: wire.Kind_LIVE, Store: &wire.Store{Source: &wire.Peer{}}},
			{Target: target[:], Kind: wire.Kind_MAIL, Store: &wire.Store{Mail: [][]byte{make([]byte, 1024)}}},
		}
		want := [][]wire.StoreResult{{6}, {6, 6}, {6}, {6}}
		for i, r := range requests {
			answer := new(wire.KadAnswer)
			if err := dialed.Request(ctx, r, answer, true); err != nil {
				t.Fatal(index, r.Kind, err)
			}
			if index {
				if answer.Responsible || len(answer.Results) != 0 {
					t.Fatalf("index node answered %v for %v", answer, r.Kind)
				}
				continue
			}
			if !answer.Responsible || !slices.Equal(answer.Results, want[i]) || answer.Spill || answer.Load != 0 {
				t.Fatalf("%v: %v", r.Kind, answer)
			}
		}
		// A search: responsible, no records, nothing more.
		answer := new(wire.KadAnswer)
		if err := dialed.Request(ctx, &wire.KadRequest{Target: target[:], Kind: wire.Kind_ALIAS, Search: &wire.Query{}}, answer, true); err != nil {
			t.Fatal(err)
		}
		if answer.Responsible == index || answer.More || len(answer.Aliases) != 0 {
			t.Fatalf("search %v", answer)
		}
		// A Store holding no record is malformed at a responsible node.
		err = dialed.Request(ctx, &wire.KadRequest{Target: target[:], Kind: wire.Kind_MEMBER, Store: &wire.Store{}}, new(wire.KadAnswer), true)
		var remote *protocol.RemoteError
		if !index && (!errors.As(err, &remote) || remote.Code != wire.Error_MALFORMED) {
			t.Fatal("empty store", err)
		}
		cancel()
	}
}
