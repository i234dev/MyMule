package node

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	"mymule/ed3k/nat"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// heldRelay is a relay holding our reservation, with its endpoints verified
// as RELAY and nat = 1 on a live direct connection we opened (§9.4 Listing).
type heldRelay struct {
	id       kad.ID
	verified [2]netip.AddrPort // by family: 0 = IPv4, 1 = IPv6
}

func familyIndex(v6 bool) int {
	if v6 {
		return 1
	}
	return 0
}

func verifiedRelay(c kad.Contact, s *protocol.Session) bool {
	if s == nil || s.Context().Err() != nil || !s.Initiated() {
		return false
	}
	hello := s.PeerHello()
	observed, err := endpoint.UDP(s.RemoteAddr())
	return err == nil && observed == c.Endpoint && hello.Caps&2 != 0 && hello.Nat == 1
}

// heldRelays lists relays holding a live reservation, the one chosen last
// first.
func (n *Node) heldRelays() []heldRelay {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []heldRelay
	for _, c := range n.reservations {
		if s := n.live[c]; s == nil || s.Context().Err() != nil {
			continue
		}
		if slices.ContainsFunc(out, func(h heldRelay) bool { return h.id == c.ID }) {
			continue
		}
		h := heldRelay{id: c.ID}
		for contact, s := range n.live {
			if contact.ID == c.ID && verifiedRelay(contact, s) {
				h.verified[familyIndex(contact.Endpoint.Addr().Is6())] = contact.Endpoint
			}
		}
		out = append(out, h)
	}
	return out
}

// relayNeeds reports the families where the node has an address and is not
// open (§9.4: reservations kept while there is one).
func (n *Node) relayNeeds() (v4, v6 bool) {
	now := time.Now()
	v4 = n.advertised(false).IsValid() && n.observed.State(false, now).Class != nat.Open
	v6 = n.advertised(true).IsValid() && n.observed.State(true, now).Class != nat.Open
	return
}

// relayLists builds relays4 and relays6 by the table of §9.4 Listing: up to
// 2 relays in the list of each family not open, 1 in relays6 when neither
// family is open; relays verified in both families first, then the ones
// chosen last.
func (n *Node) relayLists() (relays4, relays6 []kad.Contact) {
	need4, need6 := n.relayNeeds()
	return listRelays(n.heldRelays(), need4, need6)
}

func listRelays(held []heldRelay, need4, need6 bool) (relays4, relays6 []kad.Contact) {
	held = slices.Clone(held)
	slices.SortStableFunc(held, func(a, b heldRelay) int {
		dual := func(h heldRelay) int {
			if h.verified[0].IsValid() && h.verified[1].IsValid() {
				return 0
			}
			return 1
		}
		return dual(a) - dual(b)
	})
	pick := func(v6 bool, limit int) []kad.Contact {
		var out []kad.Contact
		for _, h := range held {
			if ep := h.verified[familyIndex(v6)]; ep.IsValid() && len(out) < limit {
				out = append(out, kad.Contact{ID: h.id, Endpoint: ep})
			}
		}
		return out
	}
	switch {
	case need4 && need6:
		return pick(false, 2), pick(true, 1)
	case need4:
		return pick(false, 2), nil
	case need6:
		return nil, pick(true, 2)
	}
	return nil, nil
}

func (n *Node) sourcePeer() *wire.Peer {
	p := new(wire.Peer)
	if ep := n.advertised(false); ep.IsValid() {
		p.Ep4 = endpoint.Append(nil, ep)
	}
	if ep := n.advertised(true); ep.IsValid() {
		p.Ep6 = endpoint.Append(nil, ep)
	}
	relays4, relays6 := n.relayLists()
	for _, c := range relays4 {
		p.Relays4 = endpoint.Append(append(p.Relays4, c.ID[:]...), c.Endpoint)
	}
	for _, c := range relays6 {
		p.Relays6 = endpoint.Append(append(p.Relays6, c.ID[:]...), c.Endpoint)
	}
	return p
}

func (n *Node) maintainRelays(ctx context.Context, retry map[kad.Contact]time.Time) {
	n.maintainRelaysFor(ctx, retry, [2]bool{true, true})
}

// maintainRelaysFor keeps reservations at 2 relays, in different sites when
// it can, and a further relay where a needed list would be empty (§9.4).
// allowed gates a family until its initial ReachTests ran (§9.3 step 1).
func (n *Node) maintainRelaysFor(ctx context.Context, retry map[kad.Contact]time.Time, allowed [2]bool) {
	if n.config.Index {
		return
	}
	for c, until := range retry {
		if !time.Now().Before(until) {
			delete(retry, c)
		}
	}
	need4, need6 := n.relayNeeds()
	for _, v6 := range []bool{false, true} {
		if !allowed[familyIndex(v6)] || v6 && !need6 || !v6 && !need4 {
			continue
		}
		candidates := n.relayCandidates(v6)
		attempts := 0
		for pass := 0; pass < 2; pass++ {
			for _, c := range candidates {
				held := n.heldRelays()
				satisfied := len(held) >= 2 && slices.ContainsFunc(held, func(h heldRelay) bool { return h.verified[familyIndex(v6)].IsValid() })
				if satisfied || attempts >= 4 || ctx.Err() != nil {
					break
				}
				if time.Now().Before(retry[c]) || slices.ContainsFunc(held, func(h heldRelay) bool {
					return h.id == c.ID && (h.verified[familyIndex(v6)].IsValid() || len(held) < 2)
				}) {
					continue
				}
				if pass == 0 && slices.ContainsFunc(held, func(h heldRelay) bool { return n.sameRelaySite(h, c.Endpoint) }) {
					continue // §9.4: relays SHOULD be in different sites
				}
				attempts++
				trial, cancel := context.WithTimeout(ctx, 5*time.Second)
				err := n.ReserveRelay(trial, c)
				cancel()
				if err == nil {
					continue
				}
				delay := time.Minute
				var remote *protocol.RemoteError
				if errors.As(err, &remote) && remote.Code == wire.Error_BUSY {
					delay = 30 * time.Minute
				}
				retry[c] = time.Now().Add(delay)
			}
		}
	}
}

// relayCandidates: connected and configured index nodes first, then
// ROUTER contacts of the family's table (§9.4 Finding relays).
func (n *Node) relayCandidates(v6 bool) []kad.Contact {
	var out []kad.Contact
	for _, c := range n.config.Indexes {
		if c.Endpoint.Addr().Is6() == v6 {
			out = append(out, c)
		}
	}
	return append(out, n.routing.Table(v6).Closest(n.id, 16)...)
}

func (n *Node) sameRelaySite(h heldRelay, ep netip.AddrPort) bool {
	site := func(a netip.Addr) netip.Prefix {
		if n.config.NetworkName != "" && endpoint.Private(a) {
			return netip.PrefixFrom(a, a.BitLen())
		}
		if a.Is6() {
			return netip.PrefixFrom(a, 48).Masked()
		}
		return netip.PrefixFrom(a, 24).Masked()
	}
	for _, v := range h.verified {
		if v.IsValid() && v.Addr().Is6() == ep.Addr().Is6() && site(v.Addr()) == site(ep.Addr()) {
			return true
		}
	}
	return false
}

func (n *Node) rememberRelay(c kad.Contact, s *protocol.Session) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.live[c] != s {
		return
	}
	n.reservations = slices.DeleteFunc(n.reservations, func(old kad.Contact) bool { return old == c || n.live[old] == nil })
	n.reservations = append([]kad.Contact{c}, n.reservations...)
	n.refreshShares()
}

type relayRoute struct {
	target kad.ID
	via    kad.Contact
}

func (n *Node) routes(p *wire.Peer) []relayRoute {
	var out []relayRoute
	if len(p.Id) != 16 {
		return nil
	}
	for i, raw := range [][]byte{p.Relays6, p.Relays4} {
		contacts, err := kad.DecodeContacts(raw, i == 0, n.config.NetworkName != "")
		if err != nil || len(contacts) > 2 {
			continue
		}
		for _, c := range contacts {
			if c.ID == n.id || c.ID == kad.ID(p.Id) {
				continue
			}
			out = append(out, relayRoute{kad.ID(p.Id), c})
		}
	}
	return out
}

// callback dials a queued downloader for a free slot (§12.5): at its last
// observed endpoint and, from 2 s on while that dial goes on, by Punch
// through the relays its FileRequest named (§9.5 step 1).
func (n *Node) callback(ctx context.Context, id kad.ID, ep netip.AddrPort, r4, r6 []byte) (*protocol.Session, error) {
	var eps []netip.AddrPort
	if endpoint.Allowed(ep, n.config.NetworkName != "") {
		eps = append(eps, ep)
	}
	var relays []kad.Contact
	for _, route := range n.routes(&wire.Peer{Id: id[:], Relays4: r4, Relays6: r6}) {
		relays = append(relays, route.via)
	}
	return n.reachPeer(ctx, id, eps, relays)
}

// wakeRelays asks Maintain to replace a lost reservation at once (§9.4).
func (n *Node) wakeRelays() {
	select {
	case n.relayWake <- struct{}{}:
	default:
	}
}

// followSuperseded moves the reservation held on s to the kept connection
// once s loses to a duplicate (§4.6, §9.4 One slot per leaf): the leaf
// repeats Relay{reserve} there at once, before s closes (review T11).
func (n *Node) followSuperseded(s *protocol.Session) {
	lost := s.Superseded()
	if lost == nil {
		return
	}
	go func() {
		select {
		case <-s.Context().Done():
			return
		case <-lost:
		}
		kept := n.keptSession(s)
		if kept == nil {
			return
		}
		ctx, cancel := context.WithTimeout(n.ctx, 5*time.Second)
		err := n.relays.Move(ctx, kept)
		cancel()
		if err != nil {
			n.wakeRelays()
			return
		}
		n.mu.Lock()
		var contact kad.Contact
		for c, live := range n.live {
			if live == kept {
				contact = c
			}
		}
		n.mu.Unlock()
		if contact.Endpoint.IsValid() {
			n.rememberRelay(contact, kept)
		}
		n.followSuperseded(kept)
	}()
}

// keptSession finds the connection that won over s: same peer and family,
// open and not superseded itself, opened by either side.
func (n *Node) keptSession(s *protocol.Session) *protocol.Session {
	from, err := endpoint.UDP(s.RemoteAddr())
	if err != nil {
		return nil
	}
	ok := func(c *protocol.Session) bool {
		if c == s || c.Context().Err() != nil || c.PeerNodeID() != s.PeerNodeID() {
			return false
		}
		if ep, err := endpoint.UDP(c.RemoteAddr()); err != nil || ep.Addr().Is6() != from.Addr().Is6() {
			return false
		}
		select {
		case <-c.Superseded():
			return false
		default:
			return true
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, c := range n.live {
		if ok(c) {
			return c
		}
	}
	for c := range n.inbound {
		if ok(c) {
			return c
		}
	}
	return nil
}
