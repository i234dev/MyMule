package node

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	"mymule/ed3k/nat"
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
	n, err := Start(pc, key, Config{NetworkName: "runtime-test", Address4: address})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n, kad.Contact{ID: key.NodeID(), Endpoint: address}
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
	// Wait for B to register the first session before closing it. Otherwise
	// B can reuse that session during the short gap before accept registers it.
	old := inboundSession(ctx, b, aAddr.ID)
	if old == nil {
		t.Fatal("B did not accept the first connection")
	}
	first.Close()
	for _, s := range []*protocol.Session{first, old} {
		select {
		case <-s.Context().Done():
		case <-ctx.Done():
			t.Fatal("first connection did not close on both sides")
		}
	}
	second, err := b.Connect(ctx, aAddr)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Initiated() || inboundSession(ctx, a, bAddr.ID) == nil {
		t.Fatal("B did not open the replacement connection to A")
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
	got, err := a.reachPeer(ctx, dialScope{}, bAddr.ID, nil, nil)
	if err != nil || got != in {
		t.Fatalf("reachPeer dialled anew: %v", err)
	}
}

// Review N28, §9.4, §4.6: a leaf reserving at a relay that opened the
// connection to it holds the slot on that connection, verifies the relay on
// a dial of its own and lists it; repeated calls (each maintenance round)
// add no watcher goroutines.
func TestReserveOnRelayConnectionListed(t *testing.T) {
	for _, leafLower := range []bool{true, false} {
		t.Run(map[bool]string{true: "leaf ID lower", false: "leaf ID higher"}[leafLower], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			var relay, leaf *Node
			var relayAddr, leafAddr kad.Contact
			for {
				relay, relayAddr = testNode(t, true)
				leaf, leafAddr = testNode(t, false)
				if (bytes.Compare(leafAddr.ID[:], relayAddr.ID[:]) < 0) == leafLower {
					break
				}
			}
			if _, err := relay.Connect(ctx, leafAddr); err != nil {
				t.Fatal(err)
			}
			if inboundSession(ctx, leaf, relayAddr.ID) == nil {
				t.Fatal("no inbound session at the leaf")
			}
			// With the higher ID the leaf's check dial loses the §4.6 tie
			// to the relay's connection; protocol.Dial still finishes its
			// Hello there (review W1), so the relay is verified either way.
			if err := leaf.ReserveRelay(ctx, relayAddr); err != nil {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
			base := runtime.NumGoroutine()
			for range 50 {
				if err := leaf.ReserveRelay(ctx, relayAddr); err != nil {
					t.Fatal(err)
				}
			}
			if len(leaf.relays.Sessions(relayAddr.ID)) == 0 {
				t.Fatal("no reservation held")
			}
			if r4, _ := listRelays(leaf.heldRelays(), true, false); len(r4) != 1 || r4[0] != relayAddr {
				t.Fatalf("relay listing %v", r4)
			}
			if grown := runtime.NumGoroutine() - base; grown >= 20 {
				t.Fatalf("goroutines grew by %d over 50 ReserveRelay calls", grown)
			}
		})
	}
}

// Review N29, §4.6, §9.4: the reservation moves to the relay's connection
// kept in place of the leaf's; the relay stays listed with the endpoint the
// leaf verified, also once the losing connection closed.
func TestMovedRelayStaysListed(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	for attempt := 0; attempt < 40 && ctx.Err() == nil; attempt++ {
		relay, relayAddr := testNode(t, true)
		leaf, leafAddr := testNode(t, false)
		if bytes.Compare(relayAddr.ID[:], leafAddr.ID[:]) > 0 {
			continue // both keep the lower node ID's: the leaf's must lose
		}
		done := make(chan struct{})
		go func() { relay.Connect(ctx, leafAddr); close(done) }()
		first, err := leaf.Connect(ctx, relayAddr)
		<-done
		if err != nil {
			continue
		}
		select {
		case <-first.Superseded():
		case <-time.After(time.Second):
			continue // no duplicate this time
		}
		// As if first held the reservation when it lost.
		leaf.rememberRelay(relayAddr.ID, relayAddr.Endpoint, verifiedEndpoint(relayAddr, first))
		leaf.followSuperseded(first)
		var kept *protocol.Session
		for kept == nil && ctx.Err() == nil {
			if k, _ := leaf.keptSession(ctx, first); k != nil && k != first && slices.Contains(leaf.relays.Sessions(relayAddr.ID), k) {
				kept = k
			}
			time.Sleep(10 * time.Millisecond)
		}
		if kept == nil {
			t.Fatal("reservation not moved")
		}
		first.Close()
		<-first.Context().Done()
		time.Sleep(100 * time.Millisecond)
		r4, _ := listRelays(leaf.heldRelays(), true, false)
		if len(r4) != 1 || r4[0] != relayAddr {
			t.Fatalf("relay holding the moved reservation not listed: %v (kept initiated %v)", r4, kept.Initiated())
		}
		return
	}
	t.Skip("no simultaneous-dial duplicate came about")
}

// Review N32, §10.2, §9.2: a slow maintenance round is no resume from
// sleep; the detector's own timer shows sleep by the monotonic or the
// wall-clock gap, and resume is a local network signal in both families.
func TestSleepDetector(t *testing.T) {
	savedLinks, savedAddrs, savedRoute := interfaces, interfaceAddrs, routeSource
	defer func() { interfaces, interfaceAddrs, routeSource = savedLinks, savedAddrs, savedRoute }()
	interfaceAddrs = func() ([]net.Addr, error) { return nil, nil }
	interfaces = func() ([]net.Interface, error) { return nil, nil }
	routeSource = func(bool) netip.Addr { return netip.Addr{} }
	n, _ := testNodeAt(t, net.IPv4(127, 0, 0, 1), Config{})
	var w netWatch
	now := time.Now()
	n.watchNetwork(&w, now)
	n.watchNetwork(&w, now.Add(5*time.Minute)) // a maintenance round took 5 min
	if !n.observed.LastSignal(false).IsZero() {
		t.Fatal("a slow maintenance round counted as resume from sleep")
	}
	for _, c := range []struct {
		monotonic, wall time.Duration
		slept           bool
	}{
		{10 * time.Second, 10 * time.Second, false},
		{2*time.Minute + 10*time.Second, 2*time.Minute + 10*time.Second, false},
		{10 * time.Second, time.Hour, true},   // suspend: the monotonic clock stood still
		{time.Hour, 10 * time.Second, true},   // a clock counting suspend
		{10 * time.Second, -time.Hour, false}, // wall clock set back
	} {
		if got := sleptBetween(c.monotonic, c.wall, 10*time.Second); got != c.slept {
			t.Errorf("monotonic %v wall %v: slept %v", c.monotonic, c.wall, got)
		}
	}
	at := time.Now()
	n.resumed(at)
	for _, v6 := range []bool{false, true} {
		if !n.observed.LastSignal(v6).Equal(at) {
			t.Fatalf("resume gave no local network signal (IPv6 %v)", v6)
		}
	}
}

// reachSetup builds asker, A and B for a ReachTest over real nodes: A has
// B, an open ROUTER, in its table and the asker a connection it opened to A.
func reachSetup(t *testing.T, ctx context.Context) (asker *Node, a, b kad.Contact) {
	t.Helper()
	asker, _ = testNodeAt(t, net.IPv4(127, 0, 0, 1), Config{})
	aNode, aAddr := openRouterAt(t, net.IPv4(127, 0, 0, 2))
	_, bAddr := openRouterAt(t, net.IPv4(127, 0, 0, 3))
	if _, err := aNode.Connect(ctx, bAddr); err != nil {
		t.Fatal(err)
	}
	if _, err := asker.Connect(ctx, aAddr); err != nil {
		t.Fatal(err)
	}
	return asker, aAddr, bAddr
}

// Review N34, §9.3 step 5: a PROBE from a host the asker sent to in the
// last 60 min is no evidence; the test counts as one without a PROBE and is
// not asked again at the 30 s back-off.
func TestStaleProbeCountsAsNone(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	asker, _, b := reachSetup(t, ctx)
	// The asker sent to B's host; that connection is no candidate for A.
	toB, err := asker.Connect(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	toB.Close()
	for asker.liveSession(b.ID) != nil && ctx.Err() == nil {
		time.Sleep(5 * time.Millisecond)
	}
	var p probeSchedule
	start := time.Now()
	asker.probe(ctx, false, &p)
	if !p.tried {
		t.Fatal("no test asked")
	}
	if wait := p.due.Sub(start); wait < 30*time.Minute {
		t.Fatalf("next test in %v: a stale PROBE left the test to be asked again soon", wait)
	}
	if asker.Observed(false).Class == nat.Open {
		t.Fatal("a stale PROBE made the node open")
	}
}

// Review N35: a full sent map is pruned of entries older than 60 min, so
// saturation ends; only a send finding no room after pruning saturates.
func TestSentTrackerRecovers(t *testing.T) {
	s := &trackedSocket{sent: make(map[netip.Prefix]time.Time)}
	now := time.Now()
	host := func(i int) netip.Prefix {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32)
	}
	for i := range maxSent {
		s.sent[host(i)] = now.Add(-2 * time.Hour)
	}
	s.saturated = now.Add(time.Hour) // stuck as before the fix
	fresh := netip.MustParseAddr("192.0.2.7")
	s.record(s.host(fresh), now)
	if _, ok := s.sent[s.host(fresh)]; !ok || len(s.sent) != 1 {
		t.Fatalf("full map of old entries not pruned: %d entries", len(s.sent))
	}
	if !s.fresh(netip.MustParseAddr("192.0.2.8"), now.Add(time.Hour+time.Second)) {
		t.Fatal("saturation did not end")
	}
	for i := range maxSent {
		s.sent[host(i)] = now
	}
	s.saturated, s.pruned = time.Time{}, time.Time{}
	s.record(s.host(netip.MustParseAddr("192.0.2.9")), now)
	if !s.saturated.After(now) {
		t.Fatal("a send finding no room did not saturate")
	}
}

// Review nit (probes.go ownAddress): an address change in one family does
// not reset the ReachTest schedule of the other.
func TestProbeScheduleByFamily(t *testing.T) {
	n, _ := testNodeAt(t, net.IPv4(127, 0, 0, 1), Config{})
	due := time.Now().Add(time.Hour)
	p := probeSchedule{due: due, address: n.Observed(false).Endpoint, own: n.ownAddressIn(false)}
	n.traversal.mu.Lock()
	n.traversal.local[familyIndex(true)]++
	n.traversal.mu.Unlock()
	n.probe(t.Context(), false, &p)
	if !p.due.Equal(due) || p.changed {
		t.Fatal("an IPv6 address change reset the IPv4 ReachTest schedule")
	}
}

// Review N30, §4.1: the sources that answered first do not wait for a slow
// one past the gather time, or they would idle out before Assemble.
func TestDialSourcesDoesNotWaitForSlowSource(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	client, _ := testNode(t, false)
	_, fast := testNode(t, false)
	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })
	slowEp, err := endpoint.UDP(silent.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	client.traversal.timing.gather = 200 * time.Millisecond
	client.traversal.timing.direct = time.Minute
	start := time.Now()
	dialCtx, stopDials := context.WithCancel(ctx)
	dials := client.dialSources(dialCtx, fileScope(filehash.Digest{1}), []*sourcePeer{
		{id: fast.ID, eps: []netip.AddrPort{fast.Endpoint}},
		{id: kad.ID{0x5}, eps: []netip.AddrPort{slowEp}},
	})
	sessions, late := dials.sessions, dials.late
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("waited %v for a silent source", took)
	}
	if len(sessions) != 1 || sessions[0].PeerNodeID() != fast.ID {
		t.Fatalf("%d sessions", len(sessions))
	}
	// The silent source is still being dialled: late stays open until its
	// dial ends, here by cancelling it, and then closes without a session.
	if late == nil {
		t.Fatal("no late channel while a dial still runs")
	}
	stopDials()
	select {
	case s, ok := <-late:
		if ok {
			t.Fatal("late session from a silent source", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("late not closed after the dials were cancelled")
	}
}

// Review N33, §9.2: temporary (privacy) and deprecated IPv6 addresses are
// not the socket's address; the default route's temporary source gives way
// to the stable address of its /64, and a rotating one is no change.
func TestTemporaryIPv6Ignored(t *testing.T) {
	savedLinks, savedAddrs, savedRoute, savedUnstable := interfaces, interfaceAddrs, routeSource, unstableAddrs
	defer func() {
		interfaces, interfaceAddrs, routeSource, unstableAddrs = savedLinks, savedAddrs, savedRoute, savedUnstable
	}()
	stable := netip.MustParseAddr("2001:db8:1:2::1")
	temporary := netip.MustParseAddr("2001:db8:1:2:a:b:c:d")
	interfaces = func() ([]net.Interface, error) { return nil, nil }
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: stable.AsSlice(), Mask: net.CIDRMask(64, 128)},
			&net.IPNet{IP: temporary.AsSlice(), Mask: net.CIDRMask(64, 128)},
		}, nil
	}
	routeSource = func(v6 bool) netip.Addr {
		if v6 {
			return temporary
		}
		return netip.Addr{}
	}
	unstableAddrs = func() map[netip.Addr]bool { return map[netip.Addr]bool{temporary: true} }
	n, _ := testNodeAt(t, net.IPv4(127, 0, 0, 1), Config{})
	var w netWatch
	now := time.Now()
	n.watchNetwork(&w, now)
	if w.route[1] != stable || w.addrs[1] != stable.String() {
		t.Fatalf("route %v, addresses %q: temporary address taken", w.route[1], w.addrs[1])
	}
	// The privacy address rotates.
	temporary = netip.MustParseAddr("2001:db8:1:2:e:f:1:2")
	n.watchNetwork(&w, now.Add(time.Second))
	if !n.observed.LastSignal(true).IsZero() || n.ownAddressIn(true) != 0 {
		t.Fatal("a rotating temporary address counted as an address change")
	}
	if got := stableSource(temporary, nil, map[netip.Addr]bool{temporary: true}); got.IsValid() {
		t.Fatalf("no stable address in the /64, got %v", got)
	}
	if unstableIPv6Supported && savedUnstable() == nil {
		t.Fatal("kernel address flags not read")
	}
}
