package node

import (
	"context"
	"net"
	"testing"
	"time"

	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// contactOf is the contact of a test node at its socket's address.
func contactOf(t *testing.T, n *Node) kad.Contact {
	t.Helper()
	ep, err := endpoint.UDP(n.listener.Addr())
	if err != nil {
		t.Fatal(err)
	}
	return kad.Contact{ID: n.id, Endpoint: ep}
}

// openRouterAt starts an open ROUTER at ip, its socket's address declared.
func openRouterAt(t *testing.T, ip net.IP) (*Node, kad.Contact) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Skip("loopback address unavailable:", err)
	}
	t.Cleanup(func() { pc.Close() })
	address, err := endpoint.UDP(pc.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	n, err := Start(pc, key, Config{NetworkName: "runtime-test", Router: true, Address4: address})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n, kad.Contact{ID: key.NodeID(), Endpoint: address}
}

// hasInbound reports a live connection id opened to n.
func hasInbound(n *Node, id kad.ID) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for s := range n.inbound {
		if s.Context().Err() == nil && kad.ID(s.PeerNodeID()) == id {
			return true
		}
	}
	return false
}

// Review N27, §9.3 step 2, §4.6: A forwards a ReachTest to B over the
// connection B opened; B probes, it does not answer DENIED.
func TestForwardedReachTestOverInbound(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	a, _ := testNode(t, true)
	b, bAddr := testNode(t, true)
	if _, err := b.Connect(ctx, contactOf(t, a)); err != nil {
		t.Fatal(err)
	}
	var s interface{ Initiated() bool }
	for ctx.Err() == nil {
		got, err := a.Connect(ctx, bAddr)
		if err != nil {
			t.Fatal(err)
		}
		if !got.Initiated() {
			s = got
			reply := new(wire.ReachTest)
			err = got.Request(ctx, &wire.ReachTest{TargetId: a.id[:], TargetEp: endpoint.Append(nil, bAddr.Endpoint), Nonce: 7}, reply, false)
			if err != nil {
				t.Fatalf("forwarded ReachTest refused on a connection B opened: %v", err)
			}
			break
		}
		time.Sleep(5 * time.Millisecond) // the inbound session is not yet registered
	}
	if s == nil {
		t.Fatal("A did not reuse B's connection")
	}
}

// Review N27, §9.3: a full test asker → A → B with real nodes. A reaches B,
// an open ROUTER of its table, over the connection B opened; B's PROBE
// reaches the asker from B's address.
func TestReachTestEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	asker, _ := testNodeAt(t, net.IPv4(127, 0, 0, 1), Config{})
	a, aAddr := openRouterAt(t, net.IPv4(127, 0, 0, 2))
	b, bAddr := openRouterAt(t, net.IPv4(127, 0, 0, 3))
	// A meets B as a ROUTER on a connection it opened, then that one ends
	// and B's own connection to A is the one left.
	first, err := a.Connect(ctx, bAddr)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.routing.Table(false).Closest(bAddr.ID, 4)) == 0 {
		t.Fatal("B not in A's table")
	}
	first.Close()
	for (a.liveSession(bAddr.ID) != nil || hasInbound(b, aAddr.ID)) && ctx.Err() == nil {
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := b.Connect(ctx, aAddr); err != nil {
		t.Fatal(err)
	}
	for !hasInbound(a, bAddr.ID) && ctx.Err() == nil {
		time.Sleep(5 * time.Millisecond)
	}
	asked, src, err := asker.Reach(ctx, aAddr)
	if err != nil || !asked {
		t.Fatalf("asked %v, err %v", asked, err)
	}
	if src != bAddr.Endpoint {
		t.Fatalf("PROBE from %v, want B at %v", src, bAddr.Endpoint)
	}
}

// inboundSession waits for the session id opened to n.
func inboundSession(ctx context.Context, n *Node, id kad.ID) *protocol.Session {
	for ctx.Err() == nil {
		n.mu.Lock()
		for s := range n.inbound {
			if s.Context().Err() == nil && kad.ID(s.PeerNodeID()) == id {
				n.mu.Unlock()
				return s
			}
		}
		n.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	return nil
}

// Review N31: the dial race never owns the connection the peer opened, so
// losing the race cannot close it; reachPeer finds that session before
// dialling anew.
func TestDialRaceSharesInbound(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	a, aAddr := testNode(t, true)
	b, bAddr := testNode(t, false)
	if _, err := b.Connect(ctx, aAddr); err != nil {
		t.Fatal(err)
	}
	in := inboundSession(ctx, a, bAddr.ID)
	if in == nil {
		t.Fatal("no inbound session at A")
	}
	s, owned, err := a.dialOwned(ctx, bAddr)
	if err != nil {
		t.Fatal(err)
	}
	if owned {
		t.Fatalf("dial race owns a session it did not open (same as inbound: %v)", s == in)
	}
	if got := a.liveSession(bAddr.ID); got != in {
		t.Fatalf("liveSession missed the peer's connection: %p, want %p", got, in)
	}
	got, err := a.reachPeer(ctx, bAddr.ID, nil, nil)
	if err != nil || got != in {
		t.Fatalf("reachPeer dialled anew: %v", err)
	}
}
