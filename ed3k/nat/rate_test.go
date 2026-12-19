package nat

import (
	"net/netip"
	"testing"
	"time"
)

// len reports the keys held.
func (w *rateWindow[K]) len() int { return len(w.periods) }

// Review N23: a full rate map evicts its oldest key instead of answering
// every further check BUSY for up to a minute.
func TestRateWindowEvictsWhenFull(t *testing.T) {
	w := newRateWindow[int](4)
	now := time.Now()
	for i := range 4 {
		w.charge(i, now.Add(time.Duration(i)*time.Millisecond))
	}
	w.charge(99, now.Add(time.Second))
	if w.len() != 4 || w.count(0, now.Add(time.Second)) != 0 || w.count(99, now.Add(time.Second)) != 1 || w.count(3, now.Add(time.Second)) != 1 {
		t.Fatalf("oldest key not evicted: %v", w.periods)
	}
	w.expire(now.Add(time.Minute + 500*time.Millisecond))
	if w.len() != 1 || w.count(99, now.Add(time.Minute)) != 1 {
		t.Fatalf("expired keys kept: %v", w.periods)
	}
	if len(w.order) != 1 {
		t.Fatalf("order not pruned: %d", len(w.order))
	}
}

func TestReachRateNotBusyWhenFull(t *testing.T) {
	r := &ReachTester{rates: newRateWindow[rateKey](8)}
	for i := range 64 {
		ip := netip.AddrFrom4([4]byte{9, 9, byte(i), 1})
		if !r.allow(rateKey{'q', r.host(ip)}, 1, rateKey{}, 0) {
			t.Fatalf("asker %d refused by a full map", i)
		}
	}
	ip := netip.MustParseAddr("9.9.63.1")
	if r.allow(rateKey{'q', r.host(ip)}, 1, rateKey{}, 0) {
		t.Fatal("per-asker limit lost")
	}
}

func TestRelayRateNotBusyWhenFull(t *testing.T) {
	r := testRelay()
	for i := range 9000 {
		ip := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb9, byte(i >> 8), byte(i), 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
		if !r.limit(relayRate{host: r.host(ip), task: 'u'}, 100, relayRate{}, 0) {
			t.Fatalf("host %d refused by a full map", i)
		}
	}
}
