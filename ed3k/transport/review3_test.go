package transport

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"slices"
	"testing"
	"time"

	"mymule/ed3k/identity"
)

// orderedNodes returns two nodes, the first with the lower node ID.
func orderedNodes(t *testing.T) (lower, higher *node) {
	t.Helper()
	lower, higher = newNode(t, Config{}), newNode(t, Config{})
	first, second := lower.key.NodeID(), higher.key.NodeID()
	if bytes.Compare(first[:], second[:]) > 0 {
		lower, higher = higher, lower
	}
	return lower, higher
}

// Review W1: stream 0 (Hello) is connection setup. It opens and is accepted
// on a connection that lost the simultaneous-dial rule (§4.6), in both
// completion orders, while no other exchange opens there.
func TestHelloStreamOnLosingConnection(t *testing.T) {
	for _, lowerFirst := range []bool{true, false} {
		lower, higher := orderedNodes(t)
		ctx := ctxT(t, 5*time.Second)
		first, second := lower, higher
		if !lowerFirst {
			first, second = higher, lower
		}
		dial := func(from, to *node) (client, server *Conn) {
			id := to.key.NodeID()
			accepted := make(chan *Conn, 1)
			go func() {
				c, _ := to.ln.Accept(ctx)
				accepted <- c
			}()
			c, err := from.tr.dialTLS(ctx, to.addr(), id, ClientTLSConfig(from.key, id))
			if err != nil {
				t.Fatal(err)
			}
			s := <-accepted
			if s == nil {
				t.Fatal("not accepted")
			}
			return c, s
		}
		firstClient, firstServer := dial(first, second)
		secondClient, secondServer := dial(second, first)
		loseClient, loseServer := secondClient, secondServer
		if !lowerFirst {
			loseClient, loseServer = firstClient, firstServer
		}
		select {
		case <-loseClient.Superseded():
		default:
			t.Fatal("the higher opener's connection did not lose")
		}
		if _, err := loseClient.OpenStream(ctx); !errors.Is(err, ErrConnectionDraining) {
			t.Fatalf("losing connection opened an exchange: %v", err)
		}
		hello, err := loseClient.OpenHelloStream(ctx)
		if err != nil {
			t.Fatalf("Hello stream on the losing connection: %v", err)
		}
		if _, err := hello.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		_ = hello.Close()
		in, err := loseServer.AcceptHelloStream(ctx)
		if err != nil {
			t.Fatalf("accepting Hello on the losing connection: %v", err)
		}
		if got, err := io.ReadAll(in); err != nil || string(got) != "hello" || in.StreamID() != 0 {
			t.Fatalf("Hello stream %d: %q %v", in.StreamID(), got, err)
		}
		if _, err := loseClient.OpenHelloStream(ctx); err == nil {
			t.Fatal("second Hello stream")
		}
		_ = firstServer
		_ = secondServer
	}
}

// overlapWithLongDrain is simultaneousOverlap with a 1 s grace period and a
// 10 s limit, and an exchange the peer opened on the loser during the grace
// period, so the loser stays in its drain loop after the grace period.
func overlapWithLongDrain(t *testing.T) (lower *node, winner, loserRemote, loserLocal *Conn) {
	t.Helper()
	lower, higher := orderedNodes(t)
	lower.tr.budget.mu.Lock()
	lower.tr.budget.wait = time.Second
	lower.tr.budget.drainFor = 10 * time.Second
	lower.tr.budget.mu.Unlock()
	winner, _ = dialAccept(t, lower.tr, higher)
	other := transportWithKey(t, higher.key, Config{})
	loserRemote, loserLocal = dialAccept(t, other, lower)
	ctx := ctxT(t, 5*time.Second)
	stream, err := loserRemote.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write([]byte("open during the grace period")); err != nil {
		t.Fatal(err)
	}
	if _, err := loserLocal.AcceptStream(ctx); err != nil {
		t.Fatal(err)
	}
	return lower, winner, loserRemote, loserLocal
}

// Review W2: once a loser stopped accepting (after the grace period), the
// kept connection closing does not make it the peer's connection again (a
// session serving it has returned for good): it is closed.
func TestLoserClosesWhenWinnerClosesAfterGracePeriod(t *testing.T) {
	lower, winner, loserRemote, loserLocal := overlapWithLongDrain(t)
	if _, err := loserLocal.AcceptStream(ctxT(t, 3*time.Second)); !errors.Is(err, ErrConnectionDraining) {
		t.Fatalf("accept after the grace period: %v", err)
	}
	winner.Close(CodeClosed, "")
	waitClose(t, loserRemote, CodeClosed)
	if lower.tr.PeerConn(loserLocal.PeerNodeID(), true) == loserLocal || loserLocal.Current() {
		t.Fatal("a loser that stopped accepting serves again")
	}
}

// Review W8: a connection the budget retired while it waited in the accept
// queue is closed, not left open until its drain limit.
func TestRetiredConnectionInAcceptQueueIsClosed(t *testing.T) {
	lower, higher := orderedNodes(t)
	lower.tr.budget.mu.Lock()
	lower.tr.budget.wait = 300 * time.Millisecond
	lower.tr.budget.drainFor = 10 * time.Second
	lower.tr.budget.mu.Unlock()
	dialAccept(t, lower.tr, higher)
	other := transportWithKey(t, higher.key, Config{})
	ctx := ctxT(t, 5*time.Second)
	loser, err := other.Dial(ctx, lower.addr(), lower.key.NodeID())
	if err != nil {
		t.Fatal(err)
	}
	stream, err := loser.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write([]byte("keeps the loser draining")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(600 * time.Millisecond) // past the grace period: retired
	expectNoAccept(t, lower, 200*time.Millisecond)
	waitClose(t, loser, CodeClosed)
}

// Review W6: Deny reads a host prefix as the host group the admission
// checks look up; a prefix wider than one host is ignored.
func TestDenyNormalisesHostPrefix(t *testing.T) {
	srv := newNode(t, Config{})
	until := time.Now().Add(time.Hour)
	var none [identity.NodeIDSize]byte
	for _, host := range []string{
		"::ffff:192.0.2.7/128",     // → 192.0.2.7/32
		"2001:db8:1:2:3:4:5:6/128", // → 2001:db8:1:2::/64
		"2001:db8:1:3:ffff::/64",   // → 2001:db8:1:3::/64 (unmasked)
		"198.51.100.0/24",          // wider than a host: ignored
		"2001:db8::/48",            // wider than a host: ignored
	} {
		srv.tr.Deny(none, time.Time{}, netip.MustParsePrefix(host), until)
	}
	srv.tr.budget.mu.Lock()
	var got []string
	for host := range srv.tr.budget.blocked {
		got = append(got, host.String())
	}
	srv.tr.budget.mu.Unlock()
	slices.Sort(got)
	if want := []string{"192.0.2.7/32", "2001:db8:1:2::/64", "2001:db8:1:3::/64"}; !slices.Equal(got, want) {
		t.Fatalf("blocked %v, want %v", got, want)
	}
	addr := netip.MustParseAddrPort("[::ffff:192.0.2.7]:4662")
	if !srv.tr.budget.refusesNewFlow(addr) {
		t.Fatal("mapped address not refused")
	}
}
