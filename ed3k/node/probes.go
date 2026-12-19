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
	pruned    time.Time // last pruning of a full sent map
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
		s.record(key, time.Now())
		s.mu.Unlock()
	}
	return s.PacketConn.WriteTo(data, addr)
}

// maxSent bounds the hosts the socket remembers sending to.
const maxSent = 32768

// record notes a datagram sent to host. When the map is full, entries
// older than 60 min are pruned, at most once a minute; only a send that
// still finds no room makes the evidence unreliable, for 60 min from then
// (review N35: pruning went on while saturated, so it could last forever).
// Called with s.mu held.
func (s *trackedSocket) record(host netip.Prefix, now time.Time) {
	if _, exists := s.sent[host]; !exists && len(s.sent) >= maxSent && now.Sub(s.pruned) >= time.Minute {
		s.pruned = now
		for h, t := range s.sent {
			if now.Sub(t) > time.Hour {
				delete(s.sent, h)
			}
		}
	}
	if _, exists := s.sent[host]; exists || len(s.sent) < maxSent {
		s.sent[host] = now
		return
	}
	s.saturated = now.Add(time.Hour)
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
	if own := n.ownAddressIn(v6); state.Endpoint != p.address || own != p.own {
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
		// A PROBE from a host the node sent to in the last 60 min, or from
		// a non-acceptable address, is no evidence: the test got no PROBE
		// (§9.3 step 5; review N34), it is not asked again at once.
		received := src.IsValid() && endpoint.Allowed(src, n.config.NetworkName != "") && n.socket.fresh(src.Addr(), now)
		p.backoff = 0
		p.changed = false
		next := n.observed.Probe(peer.Endpoint, received, now)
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
// local interface addresses, a link or network change (an interface going
// up or down, the default route's source address changing). Resume from
// sleep comes from the node's sleep detector (sleep.go).
type netWatch struct {
	addrs [2]string
	links string
	route [2]netip.Addr
	ready bool
}

var (
	interfaceAddrs = net.InterfaceAddrs
	interfaces     = net.Interfaces
	routeSource    = defaultRouteSource
	unstableAddrs  = unstableIPv6
)

// stableSource replaces a temporary or deprecated default route source
// address, which the kernel prefers as source when privacy addresses are
// on, by the stable address of the same /64; invalid when there is none.
// The socket's address is the stable one (§9.2; review N33), and a privacy
// address rotating is no address change: watchNetwork leaves those out.
func stableSource(route netip.Addr, stable []netip.Addr, unstable map[netip.Addr]bool) netip.Addr {
	if !unstable[route] {
		return route
	}
	prefix := netip.PrefixFrom(route, 64).Masked()
	for _, a := range stable {
		if a.Is6() && prefix.Contains(a) {
			return a
		}
	}
	return netip.Addr{}
}

// defaultRouteSource is the source address the host sends from by its
// default route in a family. Connecting a UDP socket sends nothing.
func defaultRouteSource(v6 bool) netip.Addr {
	network, probe := "udp4", "192.0.2.1:9"
	if v6 {
		network, probe = "udp6", "[2001:db8::1]:9"
	}
	c, err := net.Dial(network, probe)
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	ep, err := endpoint.UDP(c.LocalAddr())
	if err != nil || ep.Addr().Is6() != v6 {
		return netip.Addr{}
	}
	return ep.Addr()
}

// linkState lists the interfaces that are up and running.
func linkState() string {
	list, err := interfaces()
	if err != nil {
		return ""
	}
	var up []string
	for _, i := range list {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagRunning != 0 && i.Flags&net.FlagLoopback == 0 {
			up = append(up, i.Name)
		}
	}
	slices.Sort(up)
	return strings.Join(up, ",")
}

// socketAddress resolves the socket's address in a family (§9.2 Socket's
// address): the bound address; for the wildcard address the one the
// operator names, else the default route's source address, else the only
// acceptable address the interfaces have there. Invalid: none.
func (n *Node) socketAddress(v6 bool, route netip.Addr, addrs []netip.Addr) netip.AddrPort {
	bound, err := endpoint.UDP(n.socket.LocalAddr())
	if err != nil {
		return netip.AddrPort{}
	}
	ip, port := bound.Addr().Unmap(), bound.Port()
	if !ip.IsUnspecified() {
		if ip.Is6() != v6 {
			return netip.AddrPort{}
		}
		return netip.AddrPortFrom(ip, port)
	}
	if ip.Is4() && v6 {
		return netip.AddrPort{}
	}
	named := n.config.NetworkName != ""
	if declared := n.config.Address4; !v6 && declared.IsValid() {
		return netip.AddrPortFrom(declared.Addr(), port)
	}
	if declared := n.config.Address6; v6 && declared.IsValid() {
		return netip.AddrPortFrom(declared.Addr(), port)
	}
	if route.IsValid() && route.Is6() == v6 {
		return netip.AddrPortFrom(route, port)
	}
	var only netip.AddrPort
	for _, a := range addrs {
		ep := netip.AddrPortFrom(a, port)
		if a.Is6() != v6 || !endpoint.Allowed(ep, named) {
			continue
		}
		if only.IsValid() {
			return netip.AddrPort{} // more than one
		}
		only = ep
	}
	return only
}

// socketEndpoint is the socket's address in a family as last resolved.
func (n *Node) socketEndpoint(v6 bool) netip.AddrPort {
	n.traversal.mu.Lock()
	defer n.traversal.mu.Unlock()
	return n.traversal.socket[familyIndex(v6)]
}

// updateSocket resolves the socket's address in both families and hands it
// to the observer and, when the endpoint adopted changes, to the routing
// table (§9.2: a private address in a named network is adopted while no
// endpoint has the lead).
func (n *Node) updateSocket(route [2]netip.Addr, addrs []netip.Addr) {
	for _, v6 := range []bool{false, true} {
		ep := n.socketAddress(v6, route[familyIndex(v6)], addrs)
		n.traversal.mu.Lock()
		changed := n.traversal.socket[familyIndex(v6)] != ep
		n.traversal.socket[familyIndex(v6)] = ep
		n.traversal.mu.Unlock()
		if !changed {
			continue
		}
		before := n.observed.Changes(v6)
		n.observed.SetSocket(v6, ep)
		if n.observed.Changes(v6) != before {
			if state := n.observed.State(v6, time.Now()); state.Endpoint.IsValid() {
				n.routing.Table(v6).SetAddress(state.Endpoint)
			}
			n.refreshShares()
		}
	}
}

func (n *Node) watchNetwork(w *netWatch, now time.Time) {
	var sets [2][]string
	var local []netip.Addr
	unstable := unstableAddrs()
	if addrs, err := interfaceAddrs(); err == nil {
		for _, a := range addrs {
			prefix, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			ip := prefix.Addr().Unmap()
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || unstable[ip] {
				continue
			}
			local = append(local, ip)
			sets[familyIndex(ip.Is6())] = append(sets[familyIndex(ip.Is6())], ip.String())
		}
	}
	links := linkState()
	relinked := w.ready && links != w.links
	w.links = links
	var route [2]netip.Addr
	for i, v6 := range []bool{false, true} {
		route[i] = stableSource(routeSource(v6), local, unstable)
		slices.Sort(sets[i])
		current := strings.Join(sets[i], ",")
		moved := w.ready && current != w.addrs[i]
		rerouted := w.ready && route[i] != w.route[i]
		w.addrs[i], w.route[i] = current, route[i]
		if moved {
			n.traversal.mu.Lock()
			n.traversal.local[i]++
			n.traversal.mu.Unlock()
		}
		// A link or network change counts even when no address changed.
		if moved || rerouted || relinked {
			n.observed.Signal(v6, now)
		}
	}
	n.updateSocket(route, local)
	w.ready = true
}

// offlineEnded is the local network signal "end of offline" (§9.2 Address
// moved, §10.2 Own network down). Kad's table calls it through the hook
// the node installs when a family leaves offline.
func (n *Node) offlineEnded(ipv6 bool) {
	n.observed.Signal(ipv6, time.Now())
}

// PortMappingChanged is the local network signal of a port mapping change
// (§9.1, §9.2 Address moved), for the code that keeps the mapping.
func (n *Node) PortMappingChanged(ipv6 bool) {
	n.observed.Signal(ipv6, time.Now())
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
