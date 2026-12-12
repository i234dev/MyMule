// Package nat tracks the endpoint observations used by ed3k NAT discovery.
package nat

import (
	"net/netip"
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

const observationLifetime = time.Hour

type observation struct {
	endpoint netip.AddrPort
	at       time.Time
}

// State reports the endpoint and address that currently have the lead.
type State struct {
	Class    Class
	Endpoint netip.AddrPort
	Address  netip.Addr
}

type family struct {
	open, miss bool
	first      netip.Prefix
	since      time.Time
	reports    map[netip.Prefix]observation
	last       State
	lastReport time.Time
	declared   netip.AddrPort
}

// Observer keeps at most one recent report per remote site and family.
type Observer struct {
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

// Observe counts an observation received on a direct session the node opened.
func (o *Observer) Observe(session *protocol.Session, now time.Time) bool {
	if !session.Initiated() {
		return false
	}
	peer, err := endpoint.UDP(session.RemoteAddr())
	if err != nil {
		return false
	}
	observed, err := endpoint.Parse(session.PeerHello().Observed)
	return err == nil && o.record(peer, observed, now)
}

func (o *Observer) record(peer, observed netip.AddrPort, now time.Time) bool {
	if !endpoint.Allowed(peer, false) || !endpoint.Allowed(observed, false) || peer.Addr().Is6() != observed.Addr().Is6() {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	f := o.forFamily(peer.Addr().Is6())
	if f.reports == nil {
		f.reports = make(map[netip.Prefix]observation)
	}
	for site, report := range f.reports {
		if now.Sub(report.at) > observationLifetime {
			delete(f.reports, site)
		}
	}
	mask := 24
	if peer.Addr().Is6() {
		mask = 48
	}
	site := netip.PrefixFrom(peer.Addr(), mask).Masked()
	previous, exists := f.reports[site]
	if exists && previous.at.After(now) || !exists && len(f.reports) >= 4096 {
		return false
	}
	f.reports[site] = observation{observed, now}
	if now.After(f.lastReport) {
		f.lastReport = now
	}
	oldEndpoint := f.last.Endpoint
	f.last = f.classify(now)
	if oldEndpoint != f.last.Endpoint {
		f.open = false
		f.miss = false
		f.first = netip.Prefix{}
	}
	return true
}

func (o *Observer) State(ipv6 bool, now time.Time) State {
	o.mu.Lock()
	defer o.mu.Unlock()
	f := o.forFamily(ipv6)
	if f.declared.IsValid() {
		return State{Open, f.declared, f.declared.Addr()}
	}
	if !f.lastReport.IsZero() && now.Sub(f.lastReport) > observationLifetime {
		return f.current()
	}
	f.last = f.classify(now)
	return f.current()
}

func (f *family) classify(now time.Time) State {
	byEndpoint := make(map[netip.AddrPort]int)
	byAddress := make(map[netip.Addr]int)
	for _, report := range f.reports {
		if now.Sub(report.at) > observationLifetime {
			continue
		}
		byEndpoint[report.endpoint]++
		byAddress[report.endpoint.Addr()]++
	}
	if ep, ok := lead(byEndpoint); ok {
		return State{Cone, ep, ep.Addr()}
	}
	if addr, ok := lead(byAddress); ok {
		return State{Class: Symmetric, Address: addr}
	}
	return State{}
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
	return winner, first >= 3 && first >= 2*second
}

func (f *family) current() State {
	s := f.last
	if f.open {
		s.Class = Open
	}
	return s
}

// Probe records only completed tests with a prober requested. The caller
// excludes sources with a recent outbound mapping before reporting success.
func (o *Observer) Probe(peer netip.AddrPort, received bool, now time.Time) time.Duration {
	o.mu.Lock()
	defer o.mu.Unlock()
	f := o.forFamily(peer.Addr().Is6())
	bits := 24
	if peer.Addr().Is6() {
		bits = 48
	}
	site := netip.PrefixFrom(peer.Addr(), bits).Masked()
	if received {
		f.miss = false
		if !f.open {
			if !f.first.IsValid() || now.Sub(f.since) > time.Hour {
				f.first = site
				f.since = now
				return 0
			}
			if site == f.first {
				return 30 * time.Second
			}
			f.open = true
		}
	} else if f.open {
		if !f.miss || site == f.first {
			f.miss = true
			f.first = site
			return 5 * time.Minute
		}
		f.open = false
		f.miss = false
		f.first = netip.Prefix{}
	}
	return time.Hour
}
