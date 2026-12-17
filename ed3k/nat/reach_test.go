package nat

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

// Review N14: B declines (ok = false) a target at a non-acceptable address;
// only a wrong length is MALFORMED.
func TestForwardedTargetNotAcceptable(t *testing.T) {
	r := &ReachTester{rates: make(map[rateKey]ratePeriod)}
	peer := netip.MustParseAddrPort("8.8.8.8:1")
	id := make([]byte, 16)
	for _, ep := range [][]byte{
		{10, 0, 0, 1, 0, 1}, // private
		{9, 9, 9, 9, 0, 0},  // port 0
		{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1}, // link-local
	} {
		reply, err := r.forwarded(&wire.ReachTest{TargetId: id, TargetEp: ep, Nonce: 1}, peer)
		if err != nil || reply.Ok {
			t.Fatalf("target %x: %+v %v", ep, reply, err)
		}
	}
	if _, err := r.forwarded(&wire.ReachTest{TargetId: id, TargetEp: []byte{1, 2, 3}, Nonce: 1}, peer); !errors.Is(err, protocol.ErrMalformed) {
		t.Fatalf("wrong length: %v", err)
	}
}

// Review N11: a PROBE that arrived by the time A's answer timed out counts.
func TestProbeCountsWithoutAnswer(t *testing.T) {
	inbox := make(chan transport.Probe, 2)
	src := netip.MustParseAddrPort("8.8.8.8:4662")
	inbox <- transport.Probe{Source: netip.MustParseAddrPort("[2001:4860::1]:1"), Nonce: 1}
	inbox <- transport.Probe{Source: src, Nonce: 1}
	asked, got := probeResult(context.Background(), inbox, false, false, nil)
	if !asked || got != src {
		t.Fatalf("PROBE without answer ignored: %v %v", asked, got)
	}
	asked, got = probeResult(context.Background(), inbox, false, true, time.After(time.Millisecond))
	if !asked || got.IsValid() {
		t.Fatalf("ok answer without PROBE: %v %v", asked, got)
	}
}

func TestProbeInboxRoutesByNonce(t *testing.T) {
	b := NewProbeInbox(context.Background(), nil, false)
	first, done, ok := b.Expect(7, 1)
	if !ok {
		t.Fatal("expect failed")
	}
	if _, _, ok := b.Expect(7, 1); ok {
		t.Fatal("nonce reused")
	}
	b.Deliver(transport.Probe{Source: netip.MustParseAddrPort("10.0.0.1:1"), Nonce: 7})
	b.Deliver(transport.Probe{Source: netip.MustParseAddrPort("8.8.8.8:1"), Nonce: 8})
	b.Deliver(transport.Probe{Source: netip.MustParseAddrPort("8.8.8.8:2"), Nonce: 7})
	if p := <-first; p.Source.Port() != 2 {
		t.Fatalf("wrong probe %+v", p)
	}
	done()
	if _, _, ok := b.Expect(7, 1); !ok {
		t.Fatal("nonce not released")
	}
}
