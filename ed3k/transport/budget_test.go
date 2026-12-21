package transport

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"mymule/ed3k/identity"
	quic "mymule/ed3k/third_party/gen/quic"
)

// admit exercises the budget at its two admission boundaries without
// creating a real connection for each timestamp.
func admit(b *connectionBudget, id [identity.NodeIDSize]byte, addr netip.Addr, at time.Time) (CloseCode, bool) {
	return b.charge(id, addr, at)
}

func TestConnectionRateWindows(t *testing.T) {
	now := time.Unix(100, 0)
	budget := newConnectionBudget([identity.NodeIDSize]byte{}, false)
	first := netip.MustParseAddr("2001:4860:abcd:10::1")
	same := netip.MustParseAddr("2001:4860:abcd:10::2")
	other := netip.MustParseAddr("2001:4860:abcd:11::1")
	for i := range hostRate {
		id := [identity.NodeIDSize]byte{byte(i), 1}
		if code, ban := admit(budget, id, first, now); code != CodeClosed || ban {
			t.Fatalf("completed handshake %d: close=%d, ban=%v", i, code, ban)
		}
	}
	id := [identity.NodeIDSize]byte{0, 2}
	if code, ban := admit(budget, id, same, now); code != CodeBusy || ban {
		t.Fatalf("same IPv6 /64: close=%d, ban=%v", code, ban)
	}
	if code, _ := admit(budget, id, other, now); code != CodeClosed {
		t.Fatalf("separate IPv6 /64: close=%d", code)
	}
	if code, _ := admit(budget, id, same, now.Add(time.Minute)); code != CodeClosed {
		t.Fatalf("expired rolling window: close=%d", code)
	}
}

func TestNodeBanAndPrivateHostExemption(t *testing.T) {
	budget := newConnectionBudget([identity.NodeIDSize]byte{}, true)
	now := time.Unix(100, 0)
	private := netip.MustParseAddr("127.0.0.1")
	node := [identity.NodeIDSize]byte{1}
	for i := range nodeRate {
		if code, ban := admit(budget, node, private, now); code != CodeClosed || ban {
			t.Fatalf("completed handshake %d: close=%d, ban=%v", i, code, ban)
		}
	}
	for i := range hostRate + 1 {
		if code, _ := admit(budget, [identity.NodeIDSize]byte{byte(i), 2}, private, now); code != CodeClosed {
			t.Fatalf("private host in named network: close=%d", code)
		}
	}
	if code, ban := admit(budget, node, private, now); code != CodeDenied || !ban {
		t.Fatalf("exceeded node budget: close=%d, ban=%v", code, ban)
	}
	if code, ban := admit(budget, node, private, now.Add(banPeriod-time.Second)); code != CodeDenied || ban {
		t.Fatalf("active ban: close=%d, new ban=%v", code, ban)
	}
	if code, ban := admit(budget, node, private, now.Add(banPeriod)); code != CodeClosed || ban {
		t.Fatalf("expired ban: close=%d, ban=%v", code, ban)
	}
}

func transportWithKey(t *testing.T, key *identity.NodeKey, cfg Config) *Transport {
	t.Helper()
	tr, err := NewTransport(newUDP(t), key, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	return tr
}

func waitClose(t *testing.T, conn *Conn, code CloseCode) {
	t.Helper()
	select {
	case <-conn.Context().Done():
	case <-ctxT(t, 3*time.Second).Done():
		t.Fatalf("connection remained open, expected remote code %d", code)
	}
	var ae *quic.ApplicationError
	if err := context.Cause(conn.Context()); !errors.As(err, &ae) || !ae.Remote || ae.ErrorCode != code {
		t.Fatalf("connection closed with %v, want remote code %d", err, code)
	}
}

func TestBudgetRejectsBeforeAccept(t *testing.T) {
	srv := newNode(t, Config{})
	key := newKey(t)
	var client, server *Conn
	for i := range nodeRate {
		tr := transportWithKey(t, key, Config{})
		client, server = dialAccept(t, tr, srv)
		if i+1 < nodeRate {
			client.Close(CodeClosed, "")
			waitClose(t, server, CodeClosed)
		}
	}
	tr := transportWithKey(t, key, Config{})
	if c, err := tr.Dial(ctxT(t, 5*time.Second), srv.addr(), srv.key.NodeID()); err == nil {
		waitClose(t, c, CodeDenied)
	} else {
		var ae *quic.ApplicationError
		if !errors.As(err, &ae) || ae.ErrorCode != CodeDenied {
			t.Fatalf("denied dial: %v", err)
		}
	}
	waitClose(t, client, CodeDenied)
	var ae *quic.ApplicationError
	if err := expectRejected(t, srv); !errors.As(err, &ae) || ae.ErrorCode != CodeDenied {
		t.Fatalf("rejection event: %v", err)
	}
	expectNoAccept(t, srv, 100*time.Millisecond)
}

func TestSameFamilyConnectionAlreadyHeld(t *testing.T) {
	srv := newNode(t, Config{})
	tr := transportWithKey(t, newKey(t), Config{})
	dialAccept(t, tr, srv)
	if _, err := tr.Dial(ctxT(t, time.Second), srv.addr(), srv.key.NodeID()); !errors.Is(err, ErrPeerConnected) {
		t.Fatalf("second dial: %v", err)
	}
}

// Review K19: a check dial (§10.2) may go out while the peer's inbound
// connection lives; an ordinary dial may not.
func TestCheckDialBesideInbound(t *testing.T) {
	a, b := newNode(t, Config{}), newNode(t, Config{})
	dialAccept(t, b.tr, a) // a holds b's inbound connection
	ctx := ctxT(t, 5*time.Second)
	go func() {
		for {
			if _, err := b.ln.Accept(ctx); err != nil {
				return
			}
		}
	}()
	if _, err := a.tr.Dial(ctx, b.addr(), b.key.NodeID()); !errors.Is(err, ErrPeerConnected) {
		t.Fatalf("ordinary dial: %v", err)
	}
	if _, err := a.tr.Dial(WithCheckDial(ctx), b.addr(), b.key.NodeID()); err != nil {
		t.Fatalf("check dial: %v", err)
	}
}

func TestSimultaneousConnectionsKeepLowerOpener(t *testing.T) {
	a, b := newNode(t, Config{}), newNode(t, Config{})
	for _, local := range []*node{a, b} {
		local.tr.budget.mu.Lock()
		local.tr.budget.wait = 600 * time.Millisecond
		local.tr.budget.mu.Unlock()
	}
	// Hold both reservations before starting either handshake, just as
	// independent locally initiated dials can overlap on the network.
	for _, pair := range [][2]*node{{a, b}, {b, a}} {
		release, err := pair[0].tr.budget.beginDial(pair[1].key.NodeID(), pair[1].addr())
		if err != nil {
			t.Fatal(err)
		}
		defer release()
	}

	ctx := ctxT(t, 5*time.Second)
	type result struct {
		conn *Conn
		err  error
	}
	dial := func(from, to *node) <-chan result {
		results := make(chan result, 1)
		go func() {
			id := to.key.NodeID()
			c, err := from.tr.dialTLS(ctx, to.addr(), id, ClientTLSConfig(from.key, id))
			results <- result{c, err}
		}()
		return results
	}
	first, second := dial(a, b), dial(b, a)
	fromA, fromB := <-first, <-second
	if fromA.err != nil || fromB.err != nil {
		t.Fatalf("dials: %v / %v", fromA.err, fromB.err)
	}
	atA, err := a.ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	atB, err := b.ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	aID, bID := a.key.NodeID(), b.key.NodeID()
	winClient, winServer := fromA.conn, atB
	loseClient, loseServer := fromB.conn, atA
	if bytes.Compare(aID[:], bID[:]) > 0 {
		winClient, winServer, loseClient, loseServer = loseClient, loseServer, winClient, winServer
	}
	for _, c := range []*Conn{loseClient, loseServer} {
		if _, err := c.OpenStream(ctx); !errors.Is(err, ErrConnectionDraining) {
			t.Fatalf("losing connection opened a new exchange: %v", err)
		}
	}
	roundTrip(t, winClient, winServer)
	// Review T11: each loser names the connection kept in its place.
	if loseClient.Kept() != winServer || loseServer.Kept() != winClient || winClient.Kept() != nil || winServer.Kept() != nil {
		t.Fatal("Kept does not name the kept connection")
	}
	if loseClient.Current() || loseServer.Current() || !winClient.Current() || !winServer.Current() {
		t.Fatal("Current")
	}
	if !winServer.Incoming() || winClient.Incoming() {
		t.Fatal("Incoming")
	}
	for _, pair := range [][2]*Conn{{winClient, winServer}, {winServer, winClient}} {
		local := a
		if pair[0] == fromB.conn || pair[0] == atB {
			local = b
		}
		if got := local.tr.PeerConn(pair[0].PeerNodeID(), true); got != pair[0] {
			t.Fatal("PeerConn does not return the kept connection")
		}
	}
	select {
	case <-loseClient.Context().Done():
	case <-ctx.Done():
		t.Fatal("duplicate did not drain")
	}
}

func TestRestartClosesNewConnectionWhenOldAnswers(t *testing.T) {
	srv := newNode(t, Config{})
	srv.tr.budget.mu.Lock()
	srv.tr.budget.wait = 600 * time.Millisecond
	srv.tr.budget.mu.Unlock()
	key := newKey(t)
	old := transportWithKey(t, key, Config{})
	oldClient, oldServer := dialAccept(t, old, srv)
	restarted := transportWithKey(t, key, Config{})
	newClient, _ := dialAccept(t, restarted, srv)
	waitClose(t, newClient, CodeClosed)
	roundTrip(t, oldClient, oldServer)
}

func TestNamedNetworkIsolation(t *testing.T) {
	srv := newNode(t, Config{NetworkName: "ed3k loopback alpha"})
	tr := transportWithKey(t, newKey(t), Config{NetworkName: "ed3k loopback beta"})
	if _, err := tr.Dial(ctxT(t, 150*time.Millisecond), srv.addr(), srv.key.NodeID()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wrong network: %v", err)
	}
	expectNoAccept(t, srv, 100*time.Millisecond)
	tr2 := transportWithKey(t, newKey(t), Config{NetworkName: "ed3k loopback alpha"})
	c, s := dialAccept(t, tr2, srv)
	roundTrip(t, c, s)
}

// Review T3 (spec 4e1f73e §4.6): every completed handshake counts in both
// rows, also one then closed with BUSY or DENIED.
func TestRefusedHandshakesCountInBothRows(t *testing.T) {
	b := newConnectionBudget([identity.NodeIDSize]byte{}, false)
	at := time.Unix(100, 0)
	addr := netip.MustParseAddr("192.0.2.1")
	node := [identity.NodeIDSize]byte{0xff}
	for i := range hostRate {
		if code, _ := admit(b, [identity.NodeIDSize]byte{byte(i)}, addr, at); code != CodeClosed {
			t.Fatal(code)
		}
	}
	for i := range nodeRate {
		if code, _ := admit(b, node, addr, at.Add(time.Duration(i+1)*time.Second)); code != CodeBusy {
			t.Fatal(code)
		}
	}
	if code, ban := admit(b, node, addr, at.Add(11*time.Second)); code != CodeDenied || !ban {
		t.Fatalf("eleventh handshake against a full host: close=%d, ban=%v", code, ban)
	}
	if code, _ := admit(b, [identity.NodeIDSize]byte{0xfe}, addr, at.Add(time.Minute)); code != CodeClosed {
		t.Fatal("host still full a minute after the window filled")
	}

	// A banned node's handshake uses up its host's budget.
	other := netip.MustParseAddr("192.0.2.2")
	for i := range hostRate - 1 {
		admit(b, node, other, at.Add(time.Duration(i)*time.Millisecond+time.Minute))
	}
	if code, _ := admit(b, [identity.NodeIDSize]byte{0xfd}, other, at.Add(time.Minute+time.Second)); code != CodeClosed {
		t.Fatalf("last place: %d", code)
	}
	if code, _ := admit(b, [identity.NodeIDSize]byte{0xfc}, other, at.Add(time.Minute+time.Second)); code != CodeBusy {
		t.Fatalf("host after banned handshakes: %d", code)
	}
}

func TestParallelDialsRequireDifferentEndpoints(t *testing.T) {
	b := newConnectionBudget([identity.NodeIDSize]byte{}, false)
	peer := [identity.NodeIDSize]byte{1}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4662}
	first, err := b.beginDial(peer, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer first()
	if _, err := b.beginDial(peer, addr); !errors.Is(err, ErrPeerConnected) {
		t.Fatalf("same endpoint: %v", err)
	}
	addr2 := &net.UDPAddr{IP: addr.IP, Port: 4663}
	second, err := b.beginDial(peer, addr2)
	if err != nil {
		t.Fatal(err)
	}
	second()
}

func TestBanTableStaysBounded(t *testing.T) {
	b := newConnectionBudget([identity.NodeIDSize]byte{}, true)
	at := time.Unix(100, 0)
	public := netip.MustParseAddr("192.0.2.1")
	private := netip.MustParseAddr("127.0.0.1")
	for i := range maxBans {
		id := [identity.NodeIDSize]byte{byte(i), byte(i >> 8)}
		b.bans[id] = at.Add(banPeriod)
	}
	node := [identity.NodeIDSize]byte{0, 0, 1}
	for range nodeRate {
		if code, _ := admit(b, node, private, at); code != CodeClosed {
			t.Fatal(code)
		}
	}
	if code, newBan := admit(b, node, private, at); code != CodeDenied || newBan || len(b.bans) != maxBans {
		t.Fatalf("full ban table: %d %v %d", code, newBan, len(b.bans))
	}
	banned := [identity.NodeIDSize]byte{1}
	for i := range hostRate {
		admit(b, [identity.NodeIDSize]byte{byte(i), 0, 2}, public, at)
	}
	if code, _ := admit(b, banned, public, at); code != CodeDenied {
		t.Fatalf("active ban did not take priority: %d", code)
	}
}

func simultaneousOverlap(t *testing.T) (lower, higher *node, winner, loserRemote, loserLocal *Conn) {
	t.Helper()
	lower, higher = newNode(t, Config{}), newNode(t, Config{})
	first, second := lower.key.NodeID(), higher.key.NodeID()
	if bytes.Compare(first[:], second[:]) > 0 {
		lower, higher = higher, lower
	}
	lower.tr.budget.mu.Lock()
	lower.tr.budget.wait = time.Second
	lower.tr.budget.drainFor = 1250 * time.Millisecond
	lower.tr.budget.mu.Unlock()
	winner, _ = dialAccept(t, lower.tr, higher)
	other := transportWithKey(t, higher.key, Config{})
	loserRemote, loserLocal = dialAccept(t, other, lower)
	return
}

func TestDuplicateDrainHasOneSlotAndADeadline(t *testing.T) {
	lower, higher, _, loserRemote, loserLocal := simultaneousOverlap(t)
	ctx := ctxT(t, 5*time.Second)
	stream, err := loserRemote.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write([]byte("exchange started during the grace period")); err != nil {
		t.Fatal(err)
	}
	if _, err := loserLocal.AcceptStream(ctx); err != nil {
		t.Fatal(err)
	}

	third := transportWithKey(t, higher.key, Config{})
	extra, err := third.Dial(ctx, lower.addr(), lower.key.NodeID())
	if err == nil {
		waitClose(t, extra, CodeClosed)
	} else {
		var ae *quic.ApplicationError
		if !errors.As(err, &ae) || ae.ErrorCode != CodeClosed {
			t.Fatalf("third handshake: %v", err)
		}
	}
	expectNoAccept(t, lower, 100*time.Millisecond)
	if _, err := loserLocal.AcceptStream(ctx); !errors.Is(err, ErrConnectionDraining) {
		t.Fatalf("accept after grace period: %v", err)
	}
	waitClose(t, loserRemote, CodeClosed)
}

func TestSurvivorResumesWhenWinnerClosesDuringGracePeriod(t *testing.T) {
	lower, _, winner, loserRemote, loserLocal := simultaneousOverlap(t)
	winner.Close(CodeClosed, "")
	ctx := ctxT(t, 4*time.Second)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		lower.tr.budget.mu.Lock()
		nowPrimary := lower.tr.budget.primary[loserLocal.link.peer] == loserLocal.link
		lower.tr.budget.mu.Unlock()
		if nowPrimary {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("surviving connection was not promoted")
		case <-tick.C:
		}
	}
	roundTrip(t, loserLocal, loserRemote)
}

type pausableWrites struct {
	net.PacketConn
	paused atomic.Bool
}

func (pc *pausableWrites) WriteTo(p []byte, addr net.Addr) (int, error) {
	if pc.paused.Load() {
		return len(p), nil
	}
	return pc.PacketConn.WriteTo(p, addr)
}

func TestAgedOutgoingYieldsToRestartWhenOldRouteIsSilent(t *testing.T) {
	lowerKey, higherKey := newKey(t), newKey(t)
	id, otherID := lowerKey.NodeID(), higherKey.NodeID()
	if bytes.Compare(id[:], otherID[:]) > 0 {
		lowerKey, higherKey = higherKey, lowerKey
	}
	lower := &node{tr: transportWithKey(t, lowerKey, Config{}), key: lowerKey}
	var err error
	lower.ln, err = lower.tr.Listen()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lower.ln.Close() })

	pc := &pausableWrites{PacketConn: newUDP(t)}
	oldListener, err := Listen(pc, higherKey, Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { oldListener.Close() })
	winner, _ := dialAccept(t, lower.tr, &node{ln: oldListener, key: higherKey})
	pc.paused.Store(true)
	lower.tr.budget.mu.Lock()
	lower.tr.budget.wait = 500 * time.Millisecond
	lower.tr.budget.now = func() time.Time { return time.Now().Add(2 * time.Second) }
	lower.tr.budget.mu.Unlock()

	restarted := transportWithKey(t, higherKey, Config{})
	replacement, accepted := dialAccept(t, restarted, lower)
	select {
	case <-winner.Context().Done():
	case <-ctxT(t, 3*time.Second).Done():
		t.Fatal("silent previous connection stayed active")
	}
	roundTrip(t, accepted, replacement)
}

// Review T12 (§4.6 "Peer restarted, own connection open"): the restart probe
// runs only where the simultaneous-dial rule would keep our own aged
// connection. Where it keeps the peer's, the new connection wins at once,
// even while the old route still answers.
func TestAgedOutgoingLosesWithoutProbeToLowerOpener(t *testing.T) {
	lowerKey, higherKey := newKey(t), newKey(t)
	id, otherID := lowerKey.NodeID(), higherKey.NodeID()
	if bytes.Compare(id[:], otherID[:]) > 0 {
		lowerKey, higherKey = higherKey, lowerKey
	}
	higher := &node{tr: transportWithKey(t, higherKey, Config{}), key: higherKey}
	var err error
	higher.ln, err = higher.tr.Listen()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { higher.ln.Close() })
	oldListener, err := Listen(newUDP(t), lowerKey, Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { oldListener.Close() })
	own, _ := dialAccept(t, higher.tr, &node{ln: oldListener, key: lowerKey})
	higher.tr.budget.mu.Lock()
	higher.tr.budget.wait = 2 * time.Second
	higher.tr.budget.now = func() time.Time { return time.Now().Add(10 * time.Second) } // own is aged
	higher.tr.budget.mu.Unlock()

	restarted := transportWithKey(t, lowerKey, Config{})
	replacement, accepted := dialAccept(t, restarted, higher)
	select {
	case <-own.Superseded():
	case <-ctxT(t, 500*time.Millisecond).Done():
		t.Fatal("own connection did not lose at once")
	}
	higher.tr.budget.mu.Lock()
	probing := len(higher.tr.budget.restarting)
	higher.tr.budget.mu.Unlock()
	if probing != 0 {
		t.Fatal("restart probe started although the tie rule keeps the peer's connection")
	}
	if own.Kept() != accepted || higher.tr.PeerConn(lowerKey.NodeID(), true) != accepted {
		t.Fatal("kept connection not reported")
	}
	roundTrip(t, replacement, accepted)
}

// Review T14: every completed handshake counts in the host row, also one
// refused because the row is full; the newest 30 are kept (§4.6). A host
// retrying against its full row stays refused until a quiet minute.
func TestRefusedHandshakesExtendFullHostRow(t *testing.T) {
	b := newConnectionBudget([identity.NodeIDSize]byte{}, false)
	at := time.Unix(100, 0)
	addr := netip.MustParseAddr("192.0.2.1")
	for i := range hostRate {
		if code, _ := admit(b, [identity.NodeIDSize]byte{byte(i)}, addr, at); code != CodeClosed {
			t.Fatal(code)
		}
	}
	later := at.Add(30 * time.Second)
	for i := range hostRate {
		if code, _ := admit(b, [identity.NodeIDSize]byte{byte(i), 1}, addr, later); code != CodeBusy {
			t.Fatal("over the host budget:", code)
		}
	}
	if n := len(b.hosts[netip.PrefixFrom(addr, 32)]); n != hostRate {
		t.Fatalf("host row keeps %d times, want %d", n, hostRate)
	}
	if code, _ := admit(b, [identity.NodeIDSize]byte{0xfe}, addr, at.Add(time.Minute)); code != CodeBusy {
		t.Fatal("refused handshakes not counted in the host row:", code)
	}
	if code, _ := admit(b, [identity.NodeIDSize]byte{0xfd}, addr, later.Add(time.Minute+time.Millisecond)); code != CodeClosed {
		t.Fatal("host not admitted after its newest 30 lie a minute back:", code)
	}
}
