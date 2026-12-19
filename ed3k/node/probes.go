package node

import (
	"context"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	"mymule/ed3k/nat"
	"mymule/ed3k/protocol"
)

// Record outbound destinations at the socket so probes, rejected handshakes
// and replies are included. Saturation suppresses evidence, never upgrades it.
type trackedSocket struct {
	net.PacketConn
	mu        sync.Mutex
	sent      map[netip.Prefix]time.Time
	unasked   map[netip.Prefix]time.Time // first datagram from a host we had not sent to in 60 min
	saturated time.Time
	routing   *kad.Node
	named     bool                  // named network: a private IPv6 address is its own host (§9.2)
	answers   map[dialKey]time.Time // last QUIC packet per dialled address and peer
}

// host is the host address of ip (IPv4 /32, IPv6 /64); in a named network
// a private address is its own host (§9.2, review N25).
func (s *trackedSocket) host(ip netip.Addr) netip.Prefix {
	bits := 32
	if ip.Is6() {
		bits = 64
		if s.named && endpoint.Private(ip) {
			bits = 128
		}
	}
	return netip.PrefixFrom(ip, bits).Masked()
}

func (s *trackedSocket) WriteTo(data []byte, addr net.Addr) (int, error) {
	if ep, err := endpoint.UDP(addr); err == nil {
		key := s.host(ep.Addr())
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
	return !now.Before(s.saturated) && now.Sub(s.sent[s.host(ip)]) > time.Hour
}

type probeSchedule struct {
	due      time.Time
	previous netip.Prefix
	address  netip.AddrPort
	own      uint64
	backoff  time.Duration
	changed  bool // own address changed: the next test is never skipped
	tried    bool // the initial tests ran (§9.3 step 1: before relays)
}

func (n *Node) probe(ctx context.Context, v6 bool, p *probeSchedule) {
	if v6 && n.config.Address6.IsValid() || !v6 && n.config.Address4.IsValid() {
		p.tried = true // operator-declared open: no ReachTest (§9.2)
		return
	}
	now := time.Now()
	state := n.Observed(v6)
	if own := n.ownAddress(); state.Endpoint != p.address || own != p.own {
		*p = probeSchedule{address: state.Endpoint, own: own, tried: p.tried, changed: p.address.IsValid() || p.own != 0}
	}
	if now.Before(p.due) {
		return
	}
	// §9.2 Testing again: an open node MAY skip a due test while holding
	// unasked-connection evidence < 60 min old, never after an address change.
	if unasked := n.observed.UnaskedAt(v6); state.Class == nat.Open && !p.changed && now.Sub(unasked) < time.Hour {
		p.due = unasked.Add(time.Hour)
		return
	}
	candidates := n.reachCandidates(v6)
	if len(candidates) == 0 {
		return // no connection to ask over yet: try again next round
	}
	p.backoff = min(time.Hour, max(30*time.Second, p.backoff*2))
	p.due = now.Add(p.backoff)
	for _, peer := range candidates {
		site := n.reachSite(peer.Endpoint.Addr())
		if site == p.previous {
			continue
		}
		p.previous = site
		// The initial tests ran once one was asked, whatever came back
		// (§9.3 step 1; review N18: not before any candidate existed).
		p.tried = true
		attempt, cancel := context.WithTimeout(ctx, 22*time.Second)
		asked, src, _ := n.Reach(attempt, peer)
		cancel()
		if ctx.Err() != nil || !asked {
			return
		}
		now = time.Now()
		if src.IsValid() && (!endpoint.Allowed(src, n.config.NetworkName != "") || !n.socket.fresh(src.Addr(), now)) {
			return
		}
		p.backoff = 0
		p.changed = false
		next := n.observed.Probe(peer.Endpoint, src.IsValid(), now)
		p.due = now.Add(next)
		if next == 0 && state.Class != nat.Open {
			n.probe(ctx, v6, p)
		}
		return
	}
}

func (n *Node) reachSite(a netip.Addr) netip.Prefix {
	if n.config.NetworkName != "" && endpoint.Private(a) {
		return netip.PrefixFrom(a, a.BitLen())
	}
	if a.Is6() {
		return netip.PrefixFrom(a, 48).Masked()
	}
	return netip.PrefixFrom(a, 24).Masked()
}

// reachCandidates lists peers to ask as A (§9.3 step 1): only connections
// the node already opened in the family, table contacts included. The asker
// dials nobody for a test: its NAT may already map a table contact, and a
// dial would pre-contact routers A could pick as B (review N3).
func (n *Node) reachCandidates(v6 bool) []kad.Contact {
	var out []kad.Contact
	n.mu.Lock()
	for c, s := range n.live {
		if c.Endpoint.Addr().Is6() == v6 && s.Context().Err() == nil && s.Initiated() {
			out = append(out, c)
		}
	}
	n.mu.Unlock()
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// noteInbound records an unasked connection (§9.2): it completed from a host
// whose first datagram arrived while the node had sent it nothing for 60 min.
// A punched connection is not one: the target sent PROBEs to the initiator
// first.
func (n *Node) noteInbound(s *protocol.Session) {
	remote, err := endpoint.UDP(s.RemoteAddr())
	if err != nil {
		return
	}
	if now := time.Now(); n.socket.wasUnasked(remote.Addr(), now) {
		n.observed.Unasked(remote, now)
	}
}

func (s *trackedSocket) wasUnasked(ip netip.Addr, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.unasked[s.host(ip)]
	delete(s.unasked, s.host(ip))
	return ok && now.Sub(at) <= time.Minute && !now.Before(s.saturated)
}

// netWatch notices local network signals (§9.2 Address moved): a change of
// local interface addresses, and resume from sleep shown by a late timer.
type netWatch struct {
	last  time.Time
	addrs [2]string
	ready bool
}

var interfaceAddrs = net.InterfaceAddrs

func (n *Node) watchNetwork(w *netWatch, interval time.Duration, now time.Time) {
	slept := !w.last.IsZero() && now.Sub(w.last) > interval+2*time.Minute
	w.last = now
	var sets [2][]string
	if addrs, err := interfaceAddrs(); err == nil {
		for _, a := range addrs {
			prefix, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			ip := prefix.Addr().Unmap()
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				continue
			}
			sets[familyIndex(ip.Is6())] = append(sets[familyIndex(ip.Is6())], ip.String())
		}
	}
	for i, v6 := range []bool{false, true} {
		slices.Sort(sets[i])
		current := strings.Join(sets[i], ",")
		moved := w.ready && current != w.addrs[i]
		w.addrs[i] = current
		if moved {
			n.traversal.mu.Lock()
			n.traversal.local++
			n.traversal.mu.Unlock()
		}
		if moved || slept {
			n.observed.Signal(v6, now)
		}
	}
	w.ready = true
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
	key := s.host(source.Addr())
	s.mu.Lock()
	defer s.mu.Unlock()
	if last, ok := s.sent[key]; ok && now.Sub(last) <= time.Hour {
		return
	}
	if s.unasked == nil {
		s.unasked = make(map[netip.Prefix]time.Time)
	}
	if len(s.unasked) >= 4096 {
		for h, at := range s.unasked {
			if now.Sub(at) > time.Minute {
				delete(s.unasked, h)
			}
		}
		if len(s.unasked) >= 4096 {
			return
		}
	}
	if _, ok := s.unasked[key]; !ok {
		s.unasked[key] = now
	}
}

type dialKey struct {
	source netip.AddrPort
	peer   [identity.ObfIDSize]byte
}

// DialAnswered is called by the obfuscation layer for every datagram under
// a dial's key (§4.5 step 1): a QUIC packet of that peer, never a PROBE.
func (s *trackedSocket) DialAnswered(source netip.AddrPort, peer [identity.ObfIDSize]byte, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.answers == nil {
		s.answers = make(map[dialKey]time.Time)
	}
	key := dialKey{source, peer}
	if _, ok := s.answers[key]; !ok && len(s.answers) >= 4096 {
		for k, at := range s.answers {
			if now.Sub(at) > time.Minute {
				delete(s.answers, k)
			}
		}
		if len(s.answers) >= 4096 {
			clear(s.answers) // a lost entry only lets a dial restart
		}
	}
	s.answers[key] = now
}

// dialAnswered reports that a QUIC packet of peer arrived from ep since.
func (s *trackedSocket) dialAnswered(ep netip.AddrPort, peer kad.ID, since time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.answers[dialKey{ep, identity.ObfID(peer)}]
	return ok && !at.Before(since)
}
