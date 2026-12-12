package nat

import (
	"net/netip"
	"testing"
	"time"
)

func TestObservedEndpointNeedsIndependentSites(t *testing.T) {
	var observer Observer
	now := time.Now()
	claimed := netip.MustParseAddrPort("9.8.7.6:1234")
	for _, peer := range []string{"8.8.8.1:42", "8.8.8.2:42", "8.8.8.3:42"} {
		if !observer.record(netip.MustParseAddrPort(peer), claimed, now) {
			t.Fatal("observation was unexpectedly rejected")
		}
	}
	if state := observer.State(false, now); state.Class != Unknown {
		t.Fatalf("one site chose an endpoint: %+v", state)
	}
	observer.record(netip.MustParseAddrPort("1.1.1.1:42"), claimed, now)
	observer.record(netip.MustParseAddrPort("8.8.4.4:42"), claimed, now)
	if state := observer.State(false, now); state.Class != Cone || state.Endpoint != claimed {
		t.Fatalf("three sites did not choose the endpoint: %+v", state)
	}
	observer.record(netip.MustParseAddrPort("1.1.1.1:42"), netip.AddrPortFrom(claimed.Addr(), 4321), now)
	observer.record(netip.MustParseAddrPort("8.8.4.4:42"), netip.AddrPortFrom(claimed.Addr(), 4322), now)
	if state := observer.State(false, now); state.Class != Symmetric || state.Address != claimed.Addr() {
		t.Fatalf("varying ports did not retain the observed address: %+v", state)
	}
}

func TestProbeEvidence(t *testing.T) {
	var o Observer
	a, b := netip.MustParseAddrPort("8.8.8.1:42"), netip.MustParseAddrPort("1.1.1.1:43")
	now := time.Now()
	o.Probe(a, true, now)
	o.Probe(a, true, now)
	if o.State(false, now).Class == Open {
		t.Fatal("one site opened node")
	}
	o.Probe(b, true, now)
	if o.State(false, now).Class != Open {
		t.Fatal("missing probe evidence")
	}
	if o.Probe(a, false, now) != 5*time.Minute {
		t.Fatal("no retry")
	}
	o.Probe(b, false, now.Add(5*time.Minute))
	if o.State(false, now).Class == Open {
		t.Fatal("misses ignored")
	}
}
