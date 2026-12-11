package transport

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"mymule/ed3k/identity"
	quic "mymule/ed3k/third_party/gen/quic"
)

func TestConnectionRateWindows(t *testing.T) {
	now := time.Unix(100, 0)
	budget := newConnectionBudget([identity.NodeIDSize]byte{}, false)
	first := netip.MustParseAddr("2001:4860:abcd:10::1")
	same := netip.MustParseAddr("2001:4860:abcd:10::2")
	other := netip.MustParseAddr("2001:4860:abcd:11::1")
	for i := range hostRate {
		id := [identity.NodeIDSize]byte{byte(i), 1}
		if code, ban := budget.charge(id, first, now); code != CodeClosed || ban {
			t.Fatalf("completed handshake %d: close=%d, ban=%v", i, code, ban)
		}
	}
	id := [identity.NodeIDSize]byte{0, 2}
	if code, ban := budget.charge(id, same, now); code != CodeBusy || ban {
		t.Fatalf("same IPv6 /64: close=%d, ban=%v", code, ban)
	}
	if code, _ := budget.charge(id, other, now); code != CodeClosed {
		t.Fatalf("separate IPv6 /64: close=%d", code)
	}
	if code, _ := budget.charge(id, same, now.Add(time.Minute)); code != CodeClosed {
		t.Fatalf("expired rolling window: close=%d", code)
	}
}

func TestNodeBanAndPrivateHostExemption(t *testing.T) {
	budget := newConnectionBudget([identity.NodeIDSize]byte{}, true)
	now := time.Unix(100, 0)
	private := netip.MustParseAddr("127.0.0.1")
	node := [identity.NodeIDSize]byte{1}
	for i := range nodeRate {
		if code, ban := budget.charge(node, private, now); code != CodeClosed || ban {
			t.Fatalf("completed handshake %d: close=%d, ban=%v", i, code, ban)
		}
	}
	for i := range hostRate + 1 {
		if code, _ := budget.charge([identity.NodeIDSize]byte{byte(i), 2}, private, now); code != CodeClosed {
			t.Fatalf("private host in named network: close=%d", code)
		}
	}
	if code, ban := budget.charge(node, private, now); code != CodeDenied || !ban {
		t.Fatalf("exceeded node budget: close=%d, ban=%v", code, ban)
	}
	if code, ban := budget.charge(node, private, now.Add(banPeriod-time.Second)); code != CodeDenied || ban {
		t.Fatalf("active ban: close=%d, new ban=%v", code, ban)
	}
	if code, ban := budget.charge(node, private, now.Add(banPeriod)); code != CodeClosed || ban {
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
