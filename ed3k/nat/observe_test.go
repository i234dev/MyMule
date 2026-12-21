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

func adopt(t *testing.T, o *Observer, ep netip.AddrPort, at time.Time, peers ...string) {
	t.Helper()
	for _, peer := range peers {
		if !o.record(netip.MustParseAddrPort(peer), ep, at) {
			t.Fatalf("report from %s rejected", peer)
		}
	}
}

// Review N2: after a quiet hour the first report, even naming the same
// endpoint, dropped the adopted endpoint and open.
func TestRetentionWhileQuiet(t *testing.T) {
	var o Observer
	now := time.Now()
	ep := netip.MustParseAddrPort("9.8.7.6:1234")
	adopt(t, &o, ep, now, "8.8.8.1:1", "1.1.1.1:1", "8.8.4.4:1")
	o.Probe(netip.MustParseAddrPort("8.8.8.1:1"), true, now)
	o.Probe(netip.MustParseAddrPort("1.1.1.1:1"), true, now)
	if s := o.State(false, now); s.Class != Open || s.Endpoint != ep {
		t.Fatalf("not open at adopted endpoint: %+v", s)
	}
	later := now.Add(2 * time.Hour)
	if s := o.State(false, later); s.Class != Open || s.Endpoint != ep {
		t.Fatalf("aging out dropped the endpoint: %+v", s)
	}
	adopt(t, &o, ep, later, "5.5.5.5:1")
	if s := o.State(false, later); s.Class != Open || s.Endpoint != ep {
		t.Fatalf("first report after quiet time dropped the endpoint: %+v", s)
	}
	other := netip.MustParseAddrPort("9.8.7.6:999")
	adopt(t, &o, other, later, "6.6.6.6:1", "7.7.7.7:1")
	if s := o.State(false, later); s.Endpoint != ep || o.Changes(false) != 1 {
		t.Fatalf("two reports without the lead moved the endpoint: %+v", s)
	}
	adopt(t, &o, other, later, "4.4.4.4:1", "3.3.3.3:1")
	if s := o.State(false, later); s.Endpoint != other || o.Changes(false) != 2 {
		t.Fatalf("new lead not adopted: %+v", s)
	}
	if s := o.State(false, later); s.Class != Open {
		t.Fatalf("an endpoint change ended open without a test: %+v", s)
	}
}

// Review N9: Address moved lets 3 sites move the endpoint right after a
// local signal, though older reports still name the old endpoint.
func TestAddressMovedAfterSignal(t *testing.T) {
	var o Observer
	now := time.Now()
	old := netip.MustParseAddrPort("9.8.7.6:1234")
	moved := netip.MustParseAddrPort("9.9.9.9:4321")
	adopt(t, &o, old, now, "8.8.8.1:1", "1.1.1.1:1", "8.8.4.4:1", "4.4.4.4:1", "3.3.3.3:1", "2.2.2.2:1")
	adopt(t, &o, moved, now.Add(time.Minute), "5.5.5.5:1", "6.6.6.6:1", "7.7.7.7:1")
	if s := o.State(false, now); s.Endpoint != old {
		t.Fatalf("moved without a signal: %+v", s)
	}
	var p Observer
	adopt(t, &p, old, now, "8.8.8.1:1", "1.1.1.1:1", "8.8.4.4:1", "4.4.4.4:1", "3.3.3.3:1", "2.2.2.2:1")
	p.Signal(false, now.Add(time.Second))
	adopt(t, &p, moved, now.Add(time.Minute), "5.5.5.5:1", "6.6.6.6:1")
	if s := p.State(false, now); s.Endpoint != old {
		t.Fatalf("two sites moved the endpoint: %+v", s)
	}
	adopt(t, &p, moved, now.Add(time.Minute), "7.7.7.7:1")
	if s := p.State(false, now); s.Endpoint != moved || p.Changes(false) != 2 {
		t.Fatalf("three sites after the signal did not move the endpoint: %+v", s)
	}
	var q Observer
	adopt(t, &q, old, now, "8.8.8.1:1", "1.1.1.1:1", "8.8.4.4:1", "4.4.4.4:1", "3.3.3.3:1", "2.2.2.2:1")
	q.Signal(false, now)
	adopt(t, &q, moved, now.Add(11*time.Minute), "5.5.5.5:1", "6.6.6.6:1", "7.7.7.7:1")
	if s := q.State(false, now); s.Endpoint != old {
		t.Fatalf("moved outside the 10 min window: %+v", s)
	}
}

// Review N8: two unasked connections from different sites are evidence
// for open; one site is not.
func TestUnaskedConnectionsOpen(t *testing.T) {
	var o Observer
	now := time.Now()
	o.Unasked(netip.MustParseAddrPort("8.8.8.1:1"), now)
	o.Unasked(netip.MustParseAddrPort("8.8.8.2:1"), now)
	if o.State(false, now).Class == Open {
		t.Fatal("one site opened the node")
	}
	o.Unasked(netip.MustParseAddrPort("1.1.1.1:1"), now.Add(30*time.Minute))
	if o.State(false, now).Class != Open {
		t.Fatal("two sites did not open the node")
	}
	// A miss followed by an unasked connection does not count towards closing.
	a, b := netip.MustParseAddrPort("8.8.8.1:1"), netip.MustParseAddrPort("1.1.1.1:1")
	o.Probe(a, false, now.Add(time.Hour))
	o.Unasked(netip.MustParseAddrPort("4.4.4.4:1"), now.Add(time.Hour+time.Minute))
	o.Probe(b, false, now.Add(time.Hour+5*time.Minute))
	if o.State(false, now).Class != Open {
		t.Fatal("misses closed the node despite an unasked connection")
	}
	var named Observer
	named.Named = true
	named.Unasked(netip.MustParseAddrPort("10.0.0.1:1"), now)
	named.Unasked(netip.MustParseAddrPort("10.0.0.2:1"), now)
	if named.State(false, now).Class != Open {
		t.Fatal("private hosts in a named network are their own sites")
	}
}

// Review N10: a symmetric node advertises its address with the socket port.
func TestAdvertisedEndpoint(t *testing.T) {
	var o Observer
	now := time.Now()
	socket := netip.MustParseAddrPort("0.0.0.0:4662")
	if ep := o.Advertised(false, socket, now); ep.IsValid() {
		t.Fatalf("advertised %v with nothing known", ep)
	}
	addr := netip.MustParseAddr("9.8.7.6")
	for i, peer := range []string{"8.8.8.1:1", "1.1.1.1:1", "8.8.4.4:1"} {
		o.record(netip.MustParseAddrPort(peer), netip.AddrPortFrom(addr, uint16(1000+i)), now)
	}
	if s := o.State(false, now); s.Class != Symmetric {
		t.Fatalf("not symmetric: %+v", s)
	}
	if ep := o.Advertised(false, socket, now); ep != netip.AddrPortFrom(addr, 4662) {
		t.Fatalf("symmetric node advertised %v", ep)
	}
	var p Observer
	p.record(netip.MustParseAddrPort("8.8.8.1:1"), netip.MustParseAddrPort("9.8.7.5:7"), now)
	if ep := p.Advertised(false, socket, now); ep != netip.MustParseAddrPort("9.8.7.5:4662") {
		t.Fatalf("best-known address not advertised: %v", ep)
	}
	var q Observer
	public := netip.MustParseAddrPort("9.1.1.1:4662")
	if ep := q.Advertised(false, public, now); ep != public {
		t.Fatalf("acceptable socket address not advertised: %v", ep)
	}
}

func (o *Observer) adoptForTest(ipv6 bool, s State) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.forFamily(ipv6).adopted = s
}

func TestProvenClosed(t *testing.T) {
	var o Observer
	now := time.Now()
	a := netip.MustParseAddrPort("8.8.8.1:1")
	if o.ProvenClosed(false, now) {
		t.Fatal("closed without a test")
	}
	o.Probe(a, false, now)
	if !o.ProvenClosed(false, now) || o.ProvenClosed(true, now) {
		t.Fatal("asked test without PROBE not closed")
	}
	o.Probe(a, true, now)
	if o.ProvenClosed(false, now) {
		t.Fatal("PROBE did not clear closed")
	}
}

// Review N17, §9.2: in a named network a private socket address is adopted
// while no endpoint has the lead; elsewhere, or public, it is not.
func TestSocketAddressAdopted(t *testing.T) {
	now := time.Now()
	sock := netip.MustParseAddrPort("10.1.2.3:4662")
	o := Observer{Named: true}
	o.SetSocket(false, sock)
	if s := o.State(false, now); s.Endpoint != sock || s.Class != Unknown || o.Changes(false) != 1 {
		t.Fatalf("named private socket not adopted: %+v, %d changes", s, o.Changes(false))
	}
	if ep := o.Advertised(false, sock, now); ep != sock {
		t.Fatalf("advertised %v", ep)
	}
	o.SetSocket(false, sock)
	if o.Changes(false) != 1 {
		t.Fatal("same socket address counted as a change")
	}
	var plain Observer
	plain.SetSocket(false, sock)
	if s := plain.State(false, now); s.Endpoint.IsValid() {
		t.Fatalf("socket adopted outside a named network: %+v", s)
	}
	public := Observer{Named: true}
	public.SetSocket(false, netip.MustParseAddrPort("9.1.1.1:4662"))
	if s := public.State(false, now); s.Endpoint.IsValid() {
		t.Fatalf("public socket adopted without reports: %+v", s)
	}
	// An endpoint with the lead replaces it.
	lead := netip.MustParseAddrPort("9.8.7.6:5")
	for i := range 3 {
		o.record(netip.AddrPortFrom(netip.AddrFrom4([4]byte{8, 8, byte(i), 1}), 1), lead, now)
	}
	if s := o.State(false, now); s.Endpoint != lead || o.Changes(false) != 2 {
		t.Fatalf("lead did not replace the socket address: %+v", s)
	}
}

// Review router 1: an observation reports an own address change only when
// it changed the adopted endpoint, not for every report counted, so that
// each outbound connection does not re-store every SOURCE record.
func TestObserveReportsOnlyRealChanges(t *testing.T) {
	var o Observer
	own := netip.MustParseAddrPort("81.40.12.7:4662")
	now := time.Now()
	changes := 0
	report := func(peer netip.AddrPort, ep netip.AddrPort, at time.Time) {
		recorded, changed := o.observe(peer, ep, at)
		if !recorded {
			t.Fatalf("report from %v not counted", peer)
		}
		if changed {
			changes++
		}
	}
	for i := range 6 {
		report(netip.AddrPortFrom(netip.AddrFrom4([4]byte{62, byte(10 + i), 3, 1}), 4662), own, now.Add(time.Duration(i)*time.Second))
	}
	for i := range 4 {
		report(netip.MustParseAddrPort("62.10.3.1:4662"), own, now.Add(time.Minute+time.Duration(i)*time.Second))
	}
	if changes != 1 || o.Changes(false) != 1 {
		t.Fatalf("10 reports of one endpoint: %d changes reported, %d adopted; want 1 and 1", changes, o.Changes(false))
	}
	moved := netip.MustParseAddrPort("81.40.99.7:4662")
	for i := range 6 {
		report(netip.AddrPortFrom(netip.AddrFrom4([4]byte{62, byte(10 + i), 3, 1}), 4662), moved, now.Add(2*time.Minute+time.Duration(i)*time.Second))
	}
	if changes != 2 || o.Changes(false) != 2 || o.State(false, now.Add(3*time.Minute)).Endpoint != moved {
		t.Fatalf("moved endpoint: %d changes reported, %d adopted, own %v", changes, o.Changes(false), o.State(false, now.Add(3*time.Minute)).Endpoint)
	}
}
