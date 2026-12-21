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
	"mymule/ed3k/transport"
)

// heldRelay is a relay holding our reservation, kept by relay node ID
// whichever connection holds the slot (review N29), with its endpoints
// verified as RELAY and nat = 1 on a direct connection we opened in that
// family (§9.4 Listing). A verified endpoint stays while the reservation
// lives, also once it moved to the relay's own connection (§4.6).
type heldRelay struct {
	id       kad.ID
	verified [2]netip.AddrPort // by family: 0 = IPv4, 1 = IPv6
	checked  [2]time.Time      // last check dial by family, at most one a minute
}

// errRelayUnverified: the reservation is held, but no connection this node
// opened verified the relay in the family asked (§9.4 Listing), so it is
// not listed there; maintenance tries it again later, not every round.
var errRelayUnverified = errors.New("ed3k: relay reserved but not verified")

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
	for _, h := range n.reservations {
		if len(n.relays.Sessions(h.id)) == 0 {
			continue
		}
		for contact, s := range n.live {
			if contact.ID == h.id && verifiedRelay(contact, s) {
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

// ReserveRelay reserves signalling capacity on a relay. The connection
// Connect returns may be the relay's own (§4.6: it carries the requests of
// both sides); the relay is then verified for listing on a direct
// connection this node opens beside it (transport.WithCheckDial, §9.4
// Listing; review N28). errRelayUnverified: the slot is held but that check
// failed, so the relay is not listed in the contact's family.
func (n *Node) ReserveRelay(ctx context.Context, contact kad.Contact) error {
	session, err := n.Connect(ctx, contact)
	if err != nil {
		return err
	}
	if err := n.relays.Reserve(ctx, session); err != nil {
		return err
	}
	n.followSuperseded(session)
	verified := verifiedRelay(contact, session) || n.relayVerified(contact)
	if !verified && n.mayCheckRelay(contact) {
		// RELAY was seen in the relay's Hello on the reserving connection
		// of this family; nat = 1 and the endpoint need a dial of our own.
		check, err := n.Connect(transport.WithCheckDial(ctx), contact)
		verified = err == nil && check.Initiated() && verifiedEndpoint(contact, check)
	}
	n.rememberRelay(contact.ID, contact.Endpoint, verified)
	if !verified {
		return errRelayUnverified
	}
	return nil
}

// mayCheckRelay allows one check dial per relay and family a minute: each
// one beside the relay's connection is a duplicate there (§4.6). Called
// with a reservation held at the relay.
func (n *Node) mayCheckRelay(c kad.Contact) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	f, now := familyIndex(c.Endpoint.Addr().Is6()), time.Now()
	i := slices.IndexFunc(n.reservations, func(h heldRelay) bool { return h.id == c.ID })
	if i < 0 {
		n.reservations = append(n.reservations, heldRelay{id: c.ID})
		i = len(n.reservations) - 1
	}
	h := &n.reservations[i]
	if now.Sub(h.checked[f]) < time.Minute {
		return false
	}
	h.checked[f] = now
	return true
}

// relayVerified reports the contact's endpoint verified for the relay
// before, on a connection since superseded or closed (review N29).
func (n *Node) relayVerified(c kad.Contact) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	i := slices.IndexFunc(n.reservations, func(h heldRelay) bool { return h.id == c.ID })
	return i >= 0 && n.reservations[i].verified[familyIndex(c.Endpoint.Addr().Is6())] == c.Endpoint
}

// verifiedEndpoint: a live connection this node opened to the contact's
// endpoint, whose Hello shows nat = 1 in that family.
func verifiedEndpoint(c kad.Contact, s *protocol.Session) bool {
	if s == nil || s.Context().Err() != nil || !s.Initiated() {
		return false
	}
	observed, err := endpoint.UDP(s.RemoteAddr())
	return err == nil && observed == c.Endpoint && s.PeerHello().Nat == 1
}

// rememberRelay puts the relay id first among the held relays, adding ep
// as verified in its family when verified, and drops relays whose
// reservation ended.
func (n *Node) rememberRelay(id kad.ID, ep netip.AddrPort, verified bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	h := heldRelay{id: id}
	if i := slices.IndexFunc(n.reservations, func(old heldRelay) bool { return old.id == id }); i >= 0 {
		h = n.reservations[i]
	}
	if verified {
		h.verified[familyIndex(ep.Addr().Is6())] = ep
	}
	n.reservations = slices.DeleteFunc(n.reservations, func(old heldRelay) bool {
		return old.id == id || len(n.relays.Sessions(old.id)) == 0
	})
	n.reservations = append([]heldRelay{h}, n.reservations...)
	n.refreshShares()
}

// relayLost runs when a reservation's connection ended: relays left with
// no reservation leave the list, the records get the new one, and
// maintenance replaces the relay at once (§9.4).
func (n *Node) relayLost() {
	n.mu.Lock()
	before := len(n.reservations)
	n.reservations = slices.DeleteFunc(n.reservations, func(h heldRelay) bool { return len(n.relays.Sessions(h.id)) == 0 })
	changed := len(n.reservations) != before
	n.mu.Unlock()
	if changed {
		n.refreshShares()
	}
	n.wakeRelays()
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
	return n.reachPeer(ctx, dialScope{}, id, eps, relays)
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
// repeats Relay{reserve} there at once, before s closes (review T11). One
// watcher per session (review N28). The relay stays listed by its node ID
// with the endpoints verified before (review N29).
func (n *Node) followSuperseded(s *protocol.Session) {
	lost := s.Superseded()
	if lost == nil {
		return
	}
	n.mu.Lock()
	if n.following[s] {
		n.mu.Unlock()
		return
	}
	if n.following == nil {
		n.following = make(map[*protocol.Session]bool)
	}
	n.following[s] = true
	n.mu.Unlock()
	go func() {
		defer func() {
			n.mu.Lock()
			delete(n.following, s)
			n.mu.Unlock()
		}()
		select {
		case <-s.Context().Done():
			return
		case <-lost:
		}
		ctx, cancel := context.WithTimeout(n.ctx, 10*time.Second)
		kept, err := n.keptSession(ctx, s)
		if err != nil || kept == nil || kept == s {
			cancel()
			n.wakeRelays()
			return
		}
		err = n.relays.Move(ctx, kept)
		cancel()
		if err != nil {
			n.wakeRelays()
			return
		}
		id := kad.ID(kept.PeerNodeID())
		remote, _ := endpoint.UDP(kept.RemoteAddr())
		n.rememberRelay(id, remote, verifiedEndpoint(kad.Contact{ID: id, Endpoint: remote}, kept))
		n.followSuperseded(kept)
	}()
}
