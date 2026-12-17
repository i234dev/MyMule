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

// Review T1: a banned address gets no answer at all, not CONNECTION_REFUSED;
// a private address in a named network is exempt.
func TestBannedAddressIsDroppedSilently(t *testing.T) {
	loopback := netip.MustParsePrefix("127.0.0.1/32")
	srv := newNode(t, Config{})
	srv.tr.Deny([identity.NodeIDSize]byte{}, time.Time{}, loopback, time.Now().Add(time.Hour))
	tr := transportWithKey(t, newKey(t), Config{})
	if _, err := tr.Dial(ctxT(t, 400*time.Millisecond), srv.addr(), srv.key.NodeID()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dial to a node banning our address: %v", err)
	}
	select {
	case r := <-srv.rejected:
		t.Fatalf("dropped flow reached QUIC: %v", r.err)
	default:
	}

	named := newNode(t, Config{NetworkName: "t1"})
	named.tr.Deny([identity.NodeIDSize]byte{}, time.Time{}, loopback, time.Now().Add(time.Hour))
	c, s := dialAccept(t, transportWithKey(t, newKey(t), Config{NetworkName: "t1"}), named)
	roundTrip(t, c, s)
}

// Spec 4e1f73e §4.6, wait after BUSY: no dial to that peer for 30 s, then
// 60 s after the next BUSY.
func TestWaitAfterBusy(t *testing.T) {
	srv := newNode(t, Config{})
	host := netip.MustParsePrefix("127.0.0.1/32")
	fill := func() {
		srv.tr.budget.mu.Lock()
		defer srv.tr.budget.mu.Unlock()
		srv.tr.budget.hosts[host] = nil
		for range hostRate {
			srv.tr.budget.hosts[host] = append(srv.tr.budget.hosts[host], time.Now())
		}
	}
	tr := transportWithKey(t, newKey(t), Config{})
	var offset time.Duration
	tr.budget.mu.Lock()
	tr.budget.now = func() time.Time { return time.Now().Add(offset) }
	tr.budget.mu.Unlock()
	shift := func(d time.Duration) {
		tr.budget.mu.Lock()
		offset += d
		tr.budget.mu.Unlock()
	}
	busy := func() {
		t.Helper()
		fill()
		c, err := tr.Dial(ctxT(t, 3*time.Second), srv.addr(), srv.key.NodeID())
		if err == nil {
			waitClose(t, c, CodeBusy)
		}
		for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			tr.budget.mu.Lock()
			wait := tr.budget.busy[srv.key.NodeID()]
			recorded := wait != nil && wait.until.After(tr.budget.now().Add(time.Second))
			tr.budget.mu.Unlock()
			if recorded {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("BUSY close not recorded")
			}
		}
	}
	dial := func() error {
		c, err := tr.Dial(ctxT(t, 3*time.Second), srv.addr(), srv.key.NodeID())
		if err == nil {
			c.Close(CodeClosed, "")
		}
		return err
	}
	busy()
	if err := dial(); !errors.Is(err, ErrPeerBusy) {
		t.Fatalf("dial right after BUSY: %v", err)
	}
	shift(31 * time.Second)
	busy()
	shift(31 * time.Second)
	if err := dial(); !errors.Is(err, ErrPeerBusy) {
		t.Fatalf("dial 31 s after the second BUSY: %v", err)
	}
	shift(30 * time.Second)
	srv.tr.budget.mu.Lock()
	srv.tr.budget.hosts[host] = nil
	srv.tr.budget.mu.Unlock()
	if err := dial(); err != nil {
		t.Fatalf("dial after the doubled wait: %v", err)
	}
}

// Review T5: the restart probe decides as soon as the old connection
// answers, not after the full wait.
func TestRestartProbeDecidesOnFirstAnswer(t *testing.T) {
	srv := newNode(t, Config{})
	srv.tr.budget.mu.Lock()
	srv.tr.budget.wait = 4 * time.Second
	srv.tr.budget.mu.Unlock()
	key := newKey(t)
	oldClient, oldServer := dialAccept(t, transportWithKey(t, key, Config{}), srv)
	start := time.Now()
	newClient, _ := dialAccept(t, transportWithKey(t, key, Config{}), srv)
	waitClose(t, newClient, CodeClosed)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("restart resolved after %v", elapsed)
	}
	roundTrip(t, oldClient, oldServer)
}

// Review T6: a peer that restarts while its duplicate drains is not locked
// out; its silent old connections close and the new one stays.
func TestRestartWhileDuplicateDrains(t *testing.T) {
	lowerKey, higherKey := newKey(t), newKey(t)
	if id, other := lowerKey.NodeID(), higherKey.NodeID(); bytes.Compare(id[:], other[:]) > 0 {
		lowerKey, higherKey = higherKey, lowerKey
	}
	lower := &node{tr: transportWithKey(t, lowerKey, Config{}), key: lowerKey}
	var err error
	if lower.ln, err = lower.tr.Listen(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lower.ln.Close() })
	lower.tr.budget.mu.Lock()
	lower.tr.budget.wait = 400 * time.Millisecond
	lower.tr.budget.mu.Unlock()

	pc := &pausableWrites{PacketConn: newUDP(t)}
	higherLn, err := Listen(pc, higherKey, Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { higherLn.Close() })
	higher := &node{ln: higherLn, tr: higherLn.Transport(), key: higherKey}
	winner, _ := dialAccept(t, lower.tr, higher)
	ctx := ctxT(t, 5*time.Second)
	loser, err := higher.tr.dialTLS(ctx, lower.addr(), lowerKey.NodeID(), ClientTLSConfig(higherKey, lowerKey.NodeID()))
	if err != nil {
		t.Fatal(err)
	}
	loserLocal, err := lower.ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-loser.Superseded():
	case <-ctx.Done():
		t.Fatal("losing duplicate not marked superseded")
	}
	if winner.Superseded() == nil {
		t.Fatal("budgeted connection without a superseded channel")
	}
	pc.paused.Store(true) // the peer restarts: its old connections go silent

	replacement, accepted := dialAccept(t, transportWithKey(t, higherKey, Config{}), lower)
	for _, old := range []*Conn{loserLocal, winner} {
		select {
		case <-old.Context().Done():
		case <-ctx.Done():
			t.Fatal("silent old connection stayed open")
		}
	}
	roundTrip(t, accepted, replacement)
	var ae *quic.ApplicationError
	if err := context.Cause(replacement.Context()); err != nil && errors.As(err, &ae) {
		t.Fatalf("replacement closed: %v", err)
	}
}
