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

// Internal review 5, item 5: a declined kind answers DECLINED only for its
// own records; a record of another kind is REJECTED, and a Store with no
// record of the kind is Error{MALFORMED} (§10.3).
func TestDeclineStoreOnlyKind(t *testing.T) {
	signed := &wire.Signed{Body: []byte{8, 1}}
	if _, err := declineStore(wire.Kind_HEAD, &wire.Store{Files: []*wire.Signed{signed}}); !errors.Is(err, protocol.ErrMalformed) {
		t.Fatal("HEAD Store holding only files:", err)
	}
	results, err := declineStore(wire.Kind_HEAD, &wire.Store{Files: []*wire.Signed{signed}, Head: signed, Aliases: []*wire.Signed{signed}})
	want := []wire.StoreResult{wire.StoreResult_REJECTED, wire.StoreResult_DECLINED, wire.StoreResult_REJECTED}
	if err != nil || !slices.Equal(results, want) {
		t.Fatal(results, err)
	}
	// Its only record after the 256th: answered per record.
	results, err = declineStore(wire.Kind_ALIAS, &wire.Store{Files: make([]*wire.Signed, 256), Aliases: []*wire.Signed{signed}})
	if err != nil || len(results) != 257 || results[256] != wire.StoreResult_REJECTED || results[0] != wire.StoreResult_REJECTED {
		t.Fatal(len(results), err)
	}
	for kind, store := range map[wire.Kind]*wire.Store{
		wire.Kind_LIVE: {Source: &wire.Peer{}}, wire.Kind_FRIEND: {Sealed: make([]byte, 384)},
		wire.Kind_GATE: {Anon: signed}, wire.Kind_CLAIM: {Names: []*wire.Signed{signed}}, wire.Kind_MAIL: {Mail: [][]byte{nil}},
		wire.Kind_MEMBER: {Members: []*wire.Signed{signed}}, wire.Kind_PART: {Head: signed}, wire.Kind_SVC: {Source: &wire.Peer{}},
	} {
		if results, err := declineStore(kind, store); err != nil || !slices.Equal(results, []wire.StoreResult{wire.StoreResult_DECLINED}) {
			t.Fatal(kind, results, err)
		}
	}
}
