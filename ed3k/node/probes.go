package node

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	"mymule/ed3k/nat"
)

// Record outbound destinations at the socket so probes, rejected handshakes
// and replies are included. Saturation suppresses evidence, never upgrades it.
type trackedSocket struct {
	net.PacketConn
	mu        sync.Mutex
	sent      map[netip.Prefix]time.Time
	saturated time.Time
	routing   *kad.Node
}

func host(ip netip.Addr) netip.Prefix {
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	return netip.PrefixFrom(ip, bits).Masked()
}

func (s *trackedSocket) WriteTo(data []byte, addr net.Addr) (int, error) {
	if ep, err := endpoint.UDP(addr); err == nil {
		key := host(ep.Addr())
		s.mu.Lock()
		now := time.Now()
		if _, exists := s.sent[key]; exists || len(s.sent) < 32768 {
			s.sent[key] = now
		} else if !now.Before(s.saturated) {
			for h, t := range s.sent {
				if now.Sub(t) > time.Hour {
					delete(s.sent, h)
				}
			}
			s.saturated = now.Add(time.Hour)
		} else {
			s.saturated = now.Add(time.Hour)
		}
		s.mu.Unlock()
	}
	return s.PacketConn.WriteTo(data, addr)
}

func (s *trackedSocket) fresh(ip netip.Addr, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !now.Before(s.saturated) && now.Sub(s.sent[host(ip)]) > time.Hour
}

type probeSchedule struct {
	due      time.Time
	previous netip.Prefix
	address  netip.AddrPort
	backoff  time.Duration
}

func (n *Node) probe(ctx context.Context, v6 bool, p *probeSchedule) {
	if v6 && n.config.Address6.IsValid() || !v6 && n.config.Address4.IsValid() {
		return
	}
	now := time.Now()
	state := n.Observed(v6)
	if state.Endpoint != p.address {
		*p = probeSchedule{address: state.Endpoint}
	}
	if now.Before(p.due) {
		return
	}
	p.backoff = min(time.Hour, max(30*time.Second, p.backoff*2))
	p.due = now.Add(p.backoff)
	bits := 24
	if v6 {
		bits = 48
	}
	for _, peer := range n.routing.Table(v6).Closest(n.id, 1280) {
		site := netip.PrefixFrom(peer.Endpoint.Addr(), bits).Masked()
		if site == p.previous {
			continue
		}
		p.previous = site
		attempt, cancel := context.WithTimeout(ctx, 22*time.Second)
		asked, src, _ := n.Reach(attempt, peer)
		cancel()
		if ctx.Err() != nil || !asked {
			return
		}
		now = time.Now()
		if src.IsValid() && (!endpoint.Allowed(src, false) || !n.socket.fresh(src.Addr(), now)) {
			return
		}
		p.backoff = 0
		next := n.observed.Probe(peer.Endpoint, src.IsValid(), now)
		p.due = now.Add(next)
		if next == 0 && state.Class != nat.Open {
			n.probe(ctx, v6, p)
		}
		return
	}
}

func (s *trackedSocket) SetReadBuffer(size int) error {
	if p, ok := s.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return p.SetReadBuffer(size)
	}
	return net.ErrClosed
}

func (s *trackedSocket) SetWriteBuffer(size int) error {
	if p, ok := s.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return p.SetWriteBuffer(size)
	}
	return net.ErrClosed
}

func (s *trackedSocket) Unmasked(source netip.AddrPort, now time.Time) {
	s.routing.Table(source.Addr().Is6()).Activity(source, now)
}
