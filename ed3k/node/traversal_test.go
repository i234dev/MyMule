package node

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	"mymule/ed3k/nat"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

func testNodeAt(t *testing.T, ip net.IP, cfg Config) (*Node, kad.Contact) {
	t.Helper()
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	return testNodeKey(t, ip, cfg, key)
}

func testNodeKey(t *testing.T, ip net.IP, cfg Config, key *identity.NodeKey) (*Node, kad.Contact) {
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
	cfg.NetworkName = "runtime-test"
	n, err := Start(pc, key, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n, kad.Contact{ID: key.NodeID(), Endpoint: address}
}

// Review X10: a queued source is redialled by itself, by node ID at the
// address of its old connection, after that connection closed.
func TestRedialQueuedSource(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	client, _ := testNode(t, false)
	_, source := testNode(t, false)
	old, err := client.Connect(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	old.Close()
	<-old.Context().Done()
	for client.liveSession(source.ID) != nil {
		time.Sleep(5 * time.Millisecond)
	}
	s, err := client.redial(ctx, old)
	if err != nil || s == old || s.PeerNodeID() != source.ID {
		t.Fatalf("redial: %v", err)
	}
}

// Review N12, §9.4 Listing: relays verified in both families first, then
// the ones chosen last; relays6 gets one when neither family is open.
func TestRelayListing(t *testing.T) {
	v4only := heldRelay{id: kad.ID{1}, verified: [2]netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:1")}}
	dual := heldRelay{id: kad.ID{2}, verified: [2]netip.AddrPort{netip.MustParseAddrPort("10.0.0.2:1"), netip.MustParseAddrPort("[fd00::2]:1")}}
	v6only := heldRelay{id: kad.ID{3}, verified: [2]netip.AddrPort{{}, netip.MustParseAddrPort("[fd00::3]:1")}}
	other := heldRelay{id: kad.ID{4}, verified: [2]netip.AddrPort{netip.MustParseAddrPort("10.0.0.4:1")}}
	r4, r6 := listRelays([]heldRelay{v4only, other, v6only, dual}, true, true)
	if len(r4) != 2 || r4[0].ID != dual.id || r4[1].ID != v4only.id || len(r6) != 1 || r6[0].ID != dual.id {
		t.Fatalf("both not open: %v %v", r4, r6)
	}
	r4, r6 = listRelays([]heldRelay{v4only, v6only}, false, true)
	if len(r4) != 0 || len(r6) != 1 || r6[0].ID != v6only.id {
		t.Fatalf("IPv6 not open: %v %v", r4, r6)
	}
	if r4, r6 = listRelays([]heldRelay{dual}, false, false); r4 != nil || r6 != nil {
		t.Fatal("open node listed relays")
	}
}

// Review N13, §9.4: a leaf reserving again in the same family keeps its
// slot instead of getting BUSY for 30 min.
func TestRelaySameFamilyReservation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	server, relay := testNode(t, true)
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := testNodeKey(t, net.IPv4(127, 0, 0, 1), Config{}, key)
	if err := leaf.ReserveRelay(ctx, relay); err != nil {
		t.Fatal(err)
	}
	// Fill the second slot on this host. A fresh leaf would now get BUSY.
	other, _ := testNode(t, false)
	if err := other.ReserveRelay(ctx, relay); err != nil {
		t.Fatal(err)
	}

	// Feed a second authenticated session to the same reservation service.
	// Use a separate listener so §4.6 cannot close the duplicate during
	// the exchange while the first socket is still answering probes.
	listener, addr := testNode(t, true)
	again, _ := testNodeKey(t, net.IPv4(127, 0, 0, 1), Config{}, key)
	if _, err := again.Connect(ctx, addr); err != nil {
		t.Fatal(err)
	}
	session := protocol.WaitPeerSession(ctx, listener.tr, key.NodeID(), true)
	if session == nil {
		t.Fatal("missing second session")
	}
	var buf bytes.Buffer
	if err := protocol.WriteFrame(&buf, &wire.Relay{Reserve: true}, false); err != nil {
		t.Fatal(err)
	}
	frame, err := protocol.ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := server.relays.Handle(ctx, session, frame)
	if err != nil || reply.(*wire.Relay).Ttl == 0 {
		t.Fatalf("second reservation in the same family: %v, %v", reply, err)
	}
}

// Review N1, §2, scope gap of review 4: ROUTER by default while open, RELAY
// while open with a free slot; never ROUTER or RELAY while not open (a
// leaf); a Leaf opts out, an index node leaves ROUTER unset.
func TestHelloRouterAndRelayBits(t *testing.T) {
	router, _ := testNodeAt(t, net.IPv4(127, 0, 0, 1), Config{Address4: netip.MustParseAddrPort("127.0.0.1:4662")})
	if caps := router.hello(false).Caps; caps&3 != 3 {
		t.Fatalf("open router caps %b", caps)
	}
	closed, _ := testNodeAt(t, net.IPv4(127, 0, 0, 1), Config{})
	if caps := closed.hello(false).Caps; caps&3 != 0 {
		t.Fatalf("router not open set caps %b", caps)
	}
	if closed.kadRouter(false) || !router.kadRouter(false) {
		t.Fatal("responsibility does not follow the advertised ROUTER bit")
	}
	leaf, _ := testNodeAt(t, net.IPv4(127, 0, 0, 1), Config{Leaf: true, Address4: netip.MustParseAddrPort("127.0.0.1:4662")})
	if caps := leaf.hello(false).Caps; caps&3 != 0 || leaf.kadRouter(false) {
		t.Fatalf("Leaf set caps %b", caps)
	}
	index, _ := testNodeAt(t, net.IPv4(127, 0, 0, 1), Config{Index: true, Address4: netip.MustParseAddrPort("127.0.0.1:4662")})
	if caps := index.hello(false).Caps; caps&1 != 0 {
		t.Fatalf("index node set ROUTER by default: caps %b", caps)
	}
}

// Review N8, §9.2: two connections arriving unasked from different hosts
// (sites, in a named network) are evidence for open; a dial back to a host
// the node contacted first is not.
func TestUnaskedConnectionsMakeOpen(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	target, contact := testNodeAt(t, net.IPv4(127, 0, 0, 1), Config{})
	_, neighbour := testNodeAt(t, net.IPv4(127, 0, 0, 2), Config{})
	first, _ := testNodeAt(t, net.IPv4(127, 0, 0, 2), Config{})
	second, _ := testNodeAt(t, net.IPv4(127, 0, 0, 3), Config{})
	// The target contacted first's host before: first's dial-in is not unasked.
	if _, err := target.Connect(ctx, neighbour); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Connect(ctx, contact); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Connect(ctx, contact); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if target.Observed(false).Class == nat.Open {
		t.Fatal("a reply to an earlier contact counted as unasked")
	}
	deadline := time.Now().Add(2 * time.Second)
	third, _ := testNodeAt(t, net.IPv4(127, 0, 0, 4), Config{})
	if _, err := third.Connect(ctx, contact); err != nil {
		t.Fatal(err)
	}
	for target.Observed(false).Class != nat.Open {
		if time.Now().After(deadline) {
			t.Fatal("two unasked connections did not make the node open")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Review N20, §9.5 step 4: the obfuscation layer tells the dialler that a
// QUIC packet of the dialled peer arrived from its address.
func TestDialAnsweredSignal(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	client, _ := testNode(t, false)
	_, server := testNode(t, false)
	before := time.Now()
	if client.socket.dialAnswered(server.Endpoint, server.ID, before) {
		t.Fatal("answered before any dial")
	}
	if _, err := client.Connect(ctx, server); err != nil {
		t.Fatal(err)
	}
	if !client.socket.dialAnswered(server.Endpoint, server.ID, before) {
		t.Fatal("no packet of the dialled peer seen")
	}
	if client.socket.dialAnswered(server.Endpoint, kad.ID{1}, before) {
		t.Fatal("packet counted for another peer")
	}
}

// Review N3, N18, §9.3 step 1: the asker dials no index node or table
// contact for a ReachTest, and without any connection to ask over the
// initial tests have not run, so no relay is taken yet.
func TestReachTestDialsNobody(t *testing.T) {
	index := kad.Contact{ID: kad.ID{9}, Endpoint: netip.MustParseAddrPort("127.0.0.9:4662")}
	n, _ := testNodeAt(t, net.IPv4(127, 0, 0, 1), Config{Indexes: []kad.Contact{index}})
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	var p probeSchedule
	n.probe(ctx, false, &p)
	if p.tried {
		t.Fatal("initial tests counted as run without a candidate")
	}
	if !n.socket.fresh(index.Endpoint.Addr(), time.Now()) {
		t.Fatal("index node dialled for a ReachTest")
	}
}

// Review N24, §4.6, §9.4: a leaf may reserve on a connection the relay
// opened, and a reservation ending wakes relay maintenance at once.
func TestReserveOnInboundAndWake(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	relay, _ := testNode(t, true)
	leaf, leafAddr := testNode(t, false)
	out, err := relay.Connect(ctx, leafAddr)
	if err != nil {
		t.Fatal(err)
	}
	var inbound *protocol.Session
	for inbound == nil && ctx.Err() == nil {
		leaf.mu.Lock()
		for s := range leaf.inbound {
			inbound = s
		}
		leaf.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	if inbound == nil || inbound.Initiated() {
		t.Fatal("no inbound session at the leaf")
	}
	if err := leaf.relays.Reserve(ctx, inbound); err != nil {
		t.Fatalf("reserve on an inbound connection: %v", err)
	}
	out.Close()
	select {
	case <-leaf.relayWake:
	case <-ctx.Done():
		t.Fatal("lost reservation did not wake relay maintenance")
	}
}

// Review T11, §4.6, §9.4: when the connection holding the leaf's
// reservation loses to a duplicate, the leaf reserves again on the kept one
// at once, so Punches keep reaching it.
func TestReservationFollowsKeptConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	for attempt := 0; attempt < 20 && ctx.Err() == nil; attempt++ {
		relay, relayAddr := testNode(t, true)
		leaf, leafAddr := testNode(t, false)
		if bytes.Compare(relayAddr.ID[:], leafAddr.ID[:]) > 0 {
			continue // both keep the lower node ID's: the leaf's must lose
		}
		// Dial each other at once: two connections complete (§4.6).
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
		// As if first held the reservation when it lost: requests on a
		// losing connection fail at once, so none can be placed after.
		leaf.followSuperseded(first)
		for ctx.Err() == nil {
			if kept, _ := leaf.keptSession(ctx, first); kept != nil && kept != first && slices.Contains(leaf.relays.Sessions(relayAddr.ID), kept) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("reservation not repeated on the kept connection")
	}
	t.Skip("no simultaneous-dial duplicate came about")
}

// Review N17, §9.2 Socket's address: bound to the wildcard address in a
// named network, the node adopts the default route's source address when
// private, advertises it and takes its routing ID.
func TestWildcardSocketAdopted(t *testing.T) {
	saved := routeSource
	defer func() { routeSource = saved }()
	routeSource = func(v6 bool) netip.Addr {
		if v6 {
			return netip.Addr{}
		}
		return netip.MustParseAddr("10.9.8.7")
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { pc.Close() })
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	n, err := Start(pc, key, Config{NetworkName: "runtime-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	want := netip.AddrPortFrom(netip.MustParseAddr("10.9.8.7"), port)
	if got := n.advertised(false); got != want {
		t.Fatalf("advertised %v, want %v", got, want)
	}
	if s := n.Observed(false); s.Endpoint != want {
		t.Fatalf("socket address not adopted: %+v", s)
	}
	if _, ok := n.routing.Table(false).Own(); !ok {
		t.Fatal("no routing ID from the adopted socket address")
	}
}

// Review N9, §9.2 Address moved: a link change without an address change,
// and the end of offline, are local network signals.
func TestLinkChangeSignals(t *testing.T) {
	savedLinks, savedAddrs := interfaces, interfaceAddrs
	defer func() { interfaces, interfaceAddrs = savedLinks, savedAddrs }()
	interfaceAddrs = func() ([]net.Addr, error) { return nil, nil }
	up := []net.Interface{{Index: 2, Name: "wlan0", Flags: net.FlagUp | net.FlagRunning}}
	interfaces = func() ([]net.Interface, error) { return up, nil }
	n, _ := testNodeAt(t, net.IPv4(127, 0, 0, 1), Config{})
	var w netWatch
	now := time.Now()
	n.watchNetwork(&w, now)
	up = []net.Interface{{Index: 3, Name: "eth0", Flags: net.FlagUp | net.FlagRunning}}
	before := n.ownAddress()
	n.watchNetwork(&w, now.Add(time.Second))
	if !n.observed.LastSignal(false).Equal(now.Add(time.Second)) {
		t.Fatal("link change without an address change gave no signal")
	}
	if n.ownAddress() != before {
		t.Fatal("link change counted as an own address change")
	}
	n.offlineEnded(true)
	if n.observed.LastSignal(true).IsZero() {
		t.Fatal("end of offline gave no signal")
	}
}
