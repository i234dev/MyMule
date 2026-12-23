package transport

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	quic "mymule/ed3k/third_party/gen/quic"
)

type dropSmallFlights struct {
	net.PacketConn
	sawReply atomic.Bool
	dropped  atomic.Int32
}

func (pc *dropSmallFlights) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) < 1213 && !pc.sawReply.Load() {
		pc.dropped.Add(1)
		return len(p), nil
	}
	return pc.PacketConn.WriteTo(p, addr)
}

func (pc *dropSmallFlights) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := pc.PacketConn.ReadFrom(p)
	if err == nil {
		pc.sawReply.Store(true)
	}
	return n, addr, err
}

func TestHandshakeSurvivesLostFragments(t *testing.T) {
	srv := newNode(t, Config{RequireRetry: true})
	pc := &dropSmallFlights{PacketConn: newUDP(t)}
	tr, err := NewTransport(pc, newKey(t), Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	c, s := dialAccept(t, tr, srv)
	if !pc.sawReply.Load() || pc.dropped.Load() < 2 {
		t.Fatal("expected loss of fragments before the complete flight")
	}
	roundTrip(t, c, s)
}

func TestIPv6Binding(t *testing.T) {
	listen := func() *net.UDPConn {
		pc, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		t.Cleanup(func() { pc.Close() })
		return pc
	}
	key := newKey(t)
	ln, err := Listen(listen(), key, Config{RequireRetry: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	tr, err := NewTransport(listen(), newKey(t), Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	c, s := dialAccept(t, tr, &node{ln: ln, key: key})
	roundTrip(t, c, s)
}

// relayRebinding keeps the client's remote endpoint fixed and gives the
// server a new source port when useSecond is set, as with a UDP NAT rebinding.
func relayRebinding(t *testing.T, server, updatedServer *net.UDPAddr, second *net.UDPConn) (frontAddr, secondAddr *net.UDPAddr, rebind, sawExpanded *atomic.Bool) {
	t.Helper()
	front, first := newUDP(t), newUDP(t)
	useSecond := new(atomic.Bool)
	expanded := new(atomic.Bool)
	var client atomic.Pointer[net.UDPAddr]
	go func() {
		var buf [2048]byte
		for {
			n, addr, err := front.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			client.Store(addr)
			if useSecond.Load() {
				if n >= 1213 {
					expanded.Store(true)
				}
				second.WriteToUDP(buf[:n], updatedServer)
			} else {
				first.WriteToUDP(buf[:n], server)
			}
		}
	}()
	for _, back := range []*net.UDPConn{first, second} {
		go func() {
			var buf [2048]byte
			for {
				n, _, err := back.ReadFromUDP(buf[:])
				if err != nil {
					return
				}
				if addr := client.Load(); addr != nil {
					front.WriteToUDP(buf[:n], addr)
				}
			}
		}()
	}
	return front.LocalAddr().(*net.UDPAddr), second.LocalAddr().(*net.UDPAddr), useSecond, expanded
}

func TestBindingValidatesReboundRoute(t *testing.T) {
	var ql qlogCollector
	setHooks(t, func(_ bool, c *quic.Config) { c.Tracer = ql.tracer }, nil, nil)
	srv := newNode(t, Config{})
	relay, updated, rebind, sawExpanded := relayRebinding(t, srv.addr(), srv.addr(), newUDP(t))
	tr := transportWithKey(t, newKey(t), Config{})
	ctx := ctxT(t, 5*time.Second)
	c, err := tr.Dial(ctx, relay, srv.key.NodeID())
	if err != nil {
		t.Fatal(err)
	}
	s, err := srv.ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, s)
	rebind.Store(true)
	// This small packet starts validation before the new server route has
	// credit for a fully padded challenge. The client's expanded response
	// supplies the remaining credit with no extra application traffic.
	c.qc.Ping()
	ticks := time.NewTicker(35 * time.Millisecond)
	defer ticks.Stop()
	for s.RemoteAddr().String() != updated.String() {
		select {
		case <-ctx.Done():
			t.Fatalf("server did not switch to %s: %v", updated, context.Cause(s.Context()))
		case <-ticks.C:
		}
	}
	if !sawExpanded.Load() {
		t.Fatal("client did not expand its path response on the wire")
	}
	roundTrip(t, c, s)
	// QUIC-005: a token must not stand in for the binding's own validation,
	// neither after the handshake nor after the switch to the new route.
	if n := ql.newTokensSent(); n != 0 {
		t.Fatalf("server sent %d NEW_TOKEN frames over the binding", n)
	}
}

func TestObfuscatedDialWithWrongNodeID(t *testing.T) {
	srv := newNode(t, Config{})
	tr := transportWithKey(t, newKey(t), Config{})
	ctx := ctxT(t, 150*time.Millisecond)
	if _, err := tr.Dial(ctx, srv.addr(), newKey(t).NodeID()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dial with wrong obfuscation ID: %v", err)
	}
	expectNoAccept(t, srv, 100*time.Millisecond)
}

func TestBindingRejectsAddressFamilyChange(t *testing.T) {
	pc, err := net.ListenUDP("udp", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	v6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	t.Cleanup(func() { v6.Close() })
	port := pc.LocalAddr().(*net.UDPAddr).Port
	addr4 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	addr6 := &net.UDPAddr{IP: net.IPv6loopback, Port: port}
	relay, _, rebind, _ := relayRebinding(t, addr4, addr6, v6)
	key := newKey(t)
	ln, err := Listen(pc, key, Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	// Verify that this listener is reachable over IPv6 as well as over
	// its original IPv4 route before checking the migration rule.
	check6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { check6.Close() })
	tr6, err := NewTransport(check6, newKey(t), Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr6.Close() })
	c6, err := tr6.Dial(ctxT(t, 3*time.Second), addr6, key.NodeID())
	if err != nil {
		t.Fatal(err)
	}
	s6, err := ln.Accept(ctxT(t, time.Second))
	if err != nil {
		t.Fatal(err)
	}
	c6.Close(CodeClosed, "")
	waitClose(t, s6, CodeClosed)
	tr := transportWithKey(t, newKey(t), Config{})
	ctx := ctxT(t, 5*time.Second)
	c, err := tr.Dial(ctx, relay, key.NodeID())
	if err != nil {
		t.Fatal(err)
	}
	s, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	original := s.RemoteAddr().String()
	rebind.Store(true)
	for range 10 {
		c.qc.Ping()
		if s.RemoteAddr().String() != original {
			t.Fatalf("server switched from IPv4 to %v", s.RemoteAddr())
		}
		time.Sleep(35 * time.Millisecond)
	}
	rebind.Store(false)
	roundTrip(t, c, s)
}
