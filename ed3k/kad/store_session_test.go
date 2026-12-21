package kad

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// Internal review 5, item 2: SOURCE stores are bounded per sender and
// second like signed ones: BUSY beyond the rate (§10.3).
func TestSourceStoreRate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dialed, node, peer := routerSession(t, ctx, true)
	// Drain the bucket a minute ahead, so it does not refill at 200/s
	// before the request arrives on a slow runner (CI macOS, run
	// 50753282140): later calls with an earlier time add no tokens.
	ahead := time.Now().Add(time.Minute)
	for range storeRateBurst {
		node.rate.allow(peer, wire.Kind_SOURCE, ahead)
	}
	target, also := ID{1}, ID{2}
	answer := new(wire.KadAnswer)
	store := &wire.Store{Source: &wire.Peer{Ep4: []byte{1, 2, 3, 4, 0, 12}}, Also: also[:]}
	if err := dialed.Request(ctx, &wire.KadRequest{Target: target[:], Kind: wire.Kind_SOURCE, Store: store}, answer, true); err != nil {
		t.Fatal(err)
	}
	if !answer.Responsible || len(answer.Results) == 0 || answer.Results[0] != wire.StoreResult_BUSY {
		t.Fatalf("SOURCE store over the rate: %v", answer)
	}
	node.records.mu.Lock()
	count := node.records.count
	node.records.mu.Unlock()
	if count != 0 {
		t.Fatal("stored over the rate:", count)
	}
}

// Internal review 5, unsure item: a peer reached over a private address on
// the public network (a LAN peer) stores no record (ip-diversity.md §1,
// Protocol.md §8.2 (8)); in a named network it does.
func TestLANPeerStoresNoSignedRecord(t *testing.T) {
	for _, named := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		dialed, node, _ := routerSession(t, ctx, named)
		key := node.testClientKey
		target := KeywordTarget("example", 0)
		now := time.Now()
		signed, err := SignRecord(key, wire.Kind_KEYWORD, target, 0, &wire.Record{Expires: uint64(now.Add(48 * time.Hour).Unix()),
			File: &wire.FileInfo{Name: "example.txt", Root: make([]byte, 32), Size: 1}})
		if err != nil {
			t.Fatal(err)
		}
		answer := new(wire.KadAnswer)
		if err := dialed.Request(ctx, &wire.KadRequest{Target: target[:], Kind: wire.Kind_KEYWORD, Store: &wire.Store{Files: []*wire.Signed{signed}}}, answer, true); err != nil {
			t.Fatal(err)
		}
		want := wire.StoreResult_REJECTED
		if named {
			want = wire.StoreResult_STORED
		}
		if !answer.Responsible || len(answer.Results) > 1 || len(answer.Results) == 1 && answer.Results[0] != want || len(answer.Results) == 0 && want != wire.StoreResult_STORED {
			t.Fatalf("named %v: %v", named, answer)
		}
		cancel()
	}
}

// routerSession returns a session dialled from a loopback address to a Kad
// router whose adopted address is public, the node and the dialler's
// address.
func routerSession(t *testing.T, ctx context.Context, named bool) (*protocol.Session, *testRouter, netip.Addr) {
	t.Helper()
	server, key := testTransport(t)
	client, clientKey := testTransport(t)
	listener, err := protocol.Listen(server, &wire.Hello{Caps: 1, Nat: 1})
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
	node := &testRouter{NewNode(Config{ID: key.NodeID(), Named: named, Address4: netip.MustParseAddrPort("8.8.4.4:4662")}), clientKey}
	node.SetRouter(func(bool) bool { return true })
	go func() {
		for ctx.Err() == nil && incoming.ServeOne(ctx, node.Handler(incoming)) == nil {
		}
	}()
	peer, _ := endpoint.UDP(incoming.RemoteAddr())
	return dialed, node, peer.Addr()
}

type testRouter struct {
	*Node
	testClientKey *identity.NodeKey
}
