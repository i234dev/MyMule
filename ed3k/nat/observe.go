// Package nat tracks the endpoint observations used by ed3k NAT discovery.
package nat

import (
	"net/netip"
	"slices"
	"sync"
	"time"

	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/protocol"
)

type Class uint32

const (
	Unknown Class = iota
	Open
	Cone
	Symmetric
)

const (
	observationLifetime = time.Hour        // §9.2: counted reports, PROBE and unasked evidence
	movedWindow         = 10 * time.Minute // §9.2 Address moved
	leadReports         = 3
)

type observation struct {
	endpoint netip.AddrPort
	at       time.Time
}

type siteTime struct {
	site netip.Prefix
	at   time.Time
}

func (s siteTime) valid() bool { return s.site.IsValid() }

// State reports the class and the endpoint or address adopted as own.
type State struct {
	Class    Class
	Endpoint netip.AddrPort
	Address  netip.Addr
}

type family struct {
	reports map[netip.Prefix]observation
	// adopted holds the class from the current leads and the endpoint and
	// address that last had the lead. Without a lead all of it is retained
	// (§9.2 Retention while quiet).
	adopted  State
	changes  uint64
	signal   time.Time
	declared netip.AddrPort
	socket   netip.AddrPort // socket's address, adopted while no endpoint is (named network, private)

	open        bool
	first       siteTime // first PROBE of a pending pair of tests
	miss        siteTime // first test of an open node that got no PROBE
	unasked     []siteTime
	lastUnasked time.Time
	noProbe     time.Time // last asked test that got no PROBE; zero after one that did
}

// Observer keeps at most one recent report per remote site and family.
// Named must be set before use in a named network (§9.2: a private address is
// its own site there).
type Observer struct {
	Named  bool
	mu     sync.Mutex
	v4, v6 family
}

func (o *Observer) forFamily(ipv6 bool) *family {
	if ipv6 {
		return &o.v6
	}
	return &o.v4
}

// DeclareOpen installs an operator-verified reachable endpoint.
func (o *Observer) DeclareOpen(ep netip.AddrPort, named bool) bool {
	if !endpoint.Allowed(ep, named) {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.forFamily(ep.Addr().Is6()).declared = ep
	return true
}

// Observe counts an observation received on a direct session the node
// opened. It reports an own address change: true only when the report
// changed the adopted endpoint or address of its family (§9.2), not for
// every report it counted (review router 1).
func (o *Observer) Observe(session *protocol.Session, now time.Time) bool {
	if !session.Initiated() {
		return false
	}
	peer, err := endpoint.UDP(session.RemoteAddr())
	if err != nil {
		return false
	}
	observed, err := endpoint.Parse(session.PeerHello().Observed)
	if err != nil {
		return false
	}
	_, changed := o.observe(peer, observed, now)
	return changed
}

func reportSite(ip netip.Addr) netip.Prefix {
	if ip.Is6() {
		return netip.PrefixFrom(ip, 48).Masked()
	}
	return netip.PrefixFrom(ip, 24).Masked()
}

// site is the ip-diversity site of a peer; in a named network a private
// address is its own site (§9.2).
func (o *Observer) site(ip netip.Addr) netip.Prefix {
	if o.Named && endpoint.Private(ip) {
		return netip.PrefixFrom(ip, ip.BitLen())
	}
	return reportSite(ip)
}

// record counts a report and reports whether it was counted.
func (o *Observer) record(peer, observed netip.AddrPort, now time.Time) bool {
	recorded, _ := o.observe(peer, observed, now)
	return recorded
}

// observe counts a report; changed reports that it changed the adopted
// endpoint or address of its family (Changes rose).
func (o *Observer) observe(peer, observed netip.AddrPort, now time.Time) (recorded, changed bool) {
	if !endpoint.Allowed(peer, false) || !endpoint.Allowed(observed, false) || peer.Addr().Is6() != observed.Addr().Is6() {
		return false, false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	f := o.forFamily(peer.Addr().Is6())
	if f.reports == nil {
		f.reports = make(map[netip.Prefix]observation)
	}
	f.prune(now)
	site := reportSite(peer.Addr())
	previous, exists := f.reports[site]
	if exists && previous.at.After(now) || !exists && len(f.reports) >= 4096 {
		return false, false
	}
	before := f.changes
	f.reports[site] = observation{observed, now}
	f.update(now)
	return true, f.changes != before
}

func (f *family) prune(now time.Time) {
	for site, report := range f.reports {
		if now.Sub(report.at) > observationLifetime {
			delete(f.reports, site)
		}
	}
}

// update applies Address moved, then the lead rule. Without a lead the
// adopted endpoint or address stays.
func (f *family) update(now time.Time) {
	f.moved(now)
	byEndpoint := make(map[netip.AddrPort]int)
	byAddress := make(map[netip.Addr]int)
	for _, report := range f.reports {
		if now.Sub(report.at) > observationLifetime {
			continue
		}
		byEndpoint[report.endpoint]++
		byAddress[report.endpoint.Addr()]++
	}
	next := f.adopted
	if ep, ok := lead(byEndpoint); ok {
		next = State{Cone, ep, ep.Addr()}
	} else if addr, ok := lead(byAddress); ok {
		// Symmetric. The adopted endpoint stays unless another address
		// took the lead: only an endpoint or address taking the lead
		// replaces it (§9.2 Retention while quiet).
		next.Class = Symmetric
		if addr != next.Address {
			next = State{Class: Symmetric, Address: addr}
		}
	}
	if next != f.adopted {
		before := f.own()
		f.adopted = next
		if after := f.own(); after.Endpoint != before.Endpoint || after.Address != before.Address {
			f.changes++
			f.first = siteTime{}
		}
	}
}

// own is the endpoint and address adopted as own: the one that had the
// lead, else the socket's where no NAT can be in front (§9.2).
func (f *family) own() State {
	s := f.adopted
	if !s.Endpoint.IsValid() && f.socket.IsValid() {
		s.Endpoint, s.Address = f.socket, f.socket.Addr()
	}
	return s
}

// SetSocket installs the socket's address in a family (§9.2 Socket's
// address; invalid: none). While no endpoint has the lead, a node in a named
// network adopts it when private, where no report counts (review N17). A
// change of the endpoint adopted is an own address change.
func (o *Observer) SetSocket(ipv6 bool, ep netip.AddrPort) {
	if !o.Named || !endpoint.Private(ep.Addr()) || !endpoint.Allowed(ep, true) || ep.Addr().Is6() != ipv6 {
		ep = netip.AddrPort{}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	f := o.forFamily(ipv6)
	before := f.own()
	f.socket = ep
	if after := f.own(); after.Endpoint != before.Endpoint || after.Address != before.Address {
		f.changes++
		f.first = siteTime{}
	}
}

// moved implements §9.2 Address moved: within 10 min of a local network
// signal, the 3 newest counted reports, all after the signal, naming one
// endpoint (or, for a symmetric node, one address) other than the adopted
// one, make older reports naming others stop counting.
func (f *family) moved(now time.Time) {
	if f.adopted.Class == Unknown || f.signal.IsZero() || now.Sub(f.signal) > movedWindow || now.Before(f.signal) {
		return
	}
	var newest []observation
	for _, report := range f.reports {
		if now.Sub(report.at) <= observationLifetime {
			newest = append(newest, report)
		}
	}
	if len(newest) < leadReports {
		return
	}
	slices.SortFunc(newest, func(a, b observation) int { return b.at.Compare(a.at) })
	cut := leadReports
	for cut < len(newest) && newest[cut].at.Equal(newest[leadReports-1].at) {
		cut++ // tie at the third report: all of that time count as newest
	}
	newest = newest[:cut]
	sameEndpoint, sameAddress := true, true
	for _, report := range newest {
		if !report.at.After(f.signal) {
			return
		}
		sameEndpoint = sameEndpoint && report.endpoint == newest[0].endpoint
		sameAddress = sameAddress && report.endpoint.Addr() == newest[0].endpoint.Addr()
	}
	keep := func(report observation) bool { return report.endpoint == newest[0].endpoint }
	switch {
	case sameEndpoint && newest[0].endpoint != f.adopted.Endpoint:
	case !sameEndpoint && sameAddress && f.adopted.Class == Symmetric && newest[0].endpoint.Addr() != f.adopted.Address:
		keep = func(report observation) bool { return report.endpoint.Addr() == newest[0].endpoint.Addr() }
	default:
		return
	}
	for site, report := range f.reports {
		if !keep(report) {
			delete(f.reports, site)
		}
	}
}

func lead[T comparable](reports map[T]int) (T, bool) {
	var winner T
	first, second := 0, 0
	for candidate, count := range reports {
		if count > first {
			winner, first, second = candidate, count, first
		} else if count > second {
			second = count
		}
	}
	return winner, first >= leadReports && first >= 2*second
}

func (o *Observer) State(ipv6 bool, now time.Time) State {
	o.mu.Lock()
	defer o.mu.Unlock()
	f := o.forFamily(ipv6)
	if f.declared.IsValid() {
		return State{Open, f.declared, f.declared.Addr()}
	}
	s := f.own()
	if f.open {
		s.Class = Open
	}
	return s
}

// Changes counts adopted endpoint or address changes in a family; a change
// is an own address change (§9.2, §9.5, §10.4).
func (o *Observer) Changes(ipv6 bool) uint64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.forFamily(ipv6).changes
}

// Signal records a local network signal in a family (§9.2 Address moved):
// a local address, link or network change, end of offline, resume from
// sleep or a port mapping change.
func (o *Observer) Signal(ipv6 bool, now time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.forFamily(ipv6).signal = now
}

// LastSignal reports the last local network signal in a family.
func (o *Observer) LastSignal(ipv6 bool) time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.forFamily(ipv6).signal
}

// Advertised returns the endpoint to advertise in a family (§9.2 Advertised
// endpoint): the adopted endpoint; else the best-known address with the
// socket's port; else the socket's own address if acceptable. socket is the
// socket's address in the family (§9.2 Socket's address, resolved by the
// caller for a wildcard bind); its port is used in both families (§8.2 (2)).
func (o *Observer) Advertised(ipv6 bool, socket netip.AddrPort, now time.Time) netip.AddrPort {
	o.mu.Lock()
	defer o.mu.Unlock()
	f := o.forFamily(ipv6)
	if f.declared.IsValid() {
		return f.declared
	}
	if own := f.own(); own.Endpoint.IsValid() {
		return own.Endpoint
	}
	address := f.adopted.Address
	if !address.IsValid() {
		counts := make(map[netip.Addr]int)
		newest := make(map[netip.Addr]time.Time)
		for _, report := range f.reports {
			if now.Sub(report.at) > observationLifetime {
				continue
			}
			a := report.endpoint.Addr()
			counts[a]++
			if report.at.After(newest[a]) {
				newest[a] = report.at
			}
		}
		for a, count := range counts {
			if count > counts[address] || count == counts[address] && newest[a].After(newest[address]) {
				address = a
			}
		}
	}
	if address.IsValid() && socket.Port() != 0 {
		return netip.AddrPortFrom(address, socket.Port())
	}
	local := netip.AddrPortFrom(socket.Addr().Unmap(), socket.Port())
	if local.Addr().Is6() == ipv6 && endpoint.Allowed(local, o.Named) {
		return local
	}
	return netip.AddrPort{}
}

// Probe records a completed test whose prober was asked (ok = true):
// received reports whether a PROBE from a host the node had not sent to in
// 60 min arrived (§9.3 step 5). peer is A; tests count only when asked of A
// in different sites. The result is the delay before the next test.
func (o *Observer) Probe(peer netip.AddrPort, received bool, now time.Time) time.Duration {
	o.mu.Lock()
	defer o.mu.Unlock()
	f := o.forFamily(peer.Addr().Is6())
	site := o.site(peer.Addr())
	if received {
		f.noProbe = time.Time{}
		f.miss = siteTime{}
		if f.open {
			return time.Hour
		}
		if f.first.valid() && now.Sub(f.first.at) <= observationLifetime && f.first.site != site {
			f.open = true
			f.first = siteTime{}
			return time.Hour
		}
		if !f.first.valid() || now.Sub(f.first.at) > observationLifetime {
			f.first = siteTime{site, now}
		}
		return 0 // the second test at once, of a peer in another site
	}
	f.noProbe = now
	if !f.open {
		return time.Hour
	}
	if f.miss.valid() && f.lastUnasked.After(f.miss.at) {
		f.miss = siteTime{} // an unasked connection since the first miss
	}
	if !f.miss.valid() || f.miss.site == site {
		f.miss = siteTime{site, now}
		return 5 * time.Minute
	}
	f.open = false
	f.miss = siteTime{}
	f.first = siteTime{}
	return time.Hour
}

// Unasked records a direct connection completing from a host the node sent
// nothing to in the last 60 min (§9.2 Unasked connections). Two from
// different sites within 60 min are evidence for open.
func (o *Observer) Unasked(peer netip.AddrPort, now time.Time) {
	if !endpoint.Allowed(peer, o.Named) {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	f := o.forFamily(peer.Addr().Is6())
	site := o.site(peer.Addr())
	f.unasked = slices.DeleteFunc(f.unasked, func(e siteTime) bool {
		return now.Sub(e.at) > observationLifetime || e.site == site
	})
	if len(f.unasked) > 0 {
		f.open = true
		f.miss = siteTime{}
	}
	if len(f.unasked) >= 16 {
		f.unasked = f.unasked[1:]
	}
	f.unasked = append(f.unasked, siteTime{site, now})
	if now.After(f.lastUnasked) {
		f.lastUnasked = now
	}
}

// ProvenClosed reports a family whose last ReachTest asked a prober and got
// no PROBE, with no unasked connection since, while the node is not open
// there (§10.4: no SOURCE at index nodes while every family is proven closed
// and no relay is held).
func (o *Observer) ProvenClosed(ipv6 bool, now time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	f := o.forFamily(ipv6)
	return !f.declared.IsValid() && !f.open && !f.noProbe.IsZero() && !now.Before(f.noProbe) && !f.lastUnasked.After(f.noProbe)
}

// UnaskedAt returns when the last unasked connection arrived in a family.
func (o *Observer) UnaskedAt(ipv6 bool) time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.forFamily(ipv6).lastUnasked
}
