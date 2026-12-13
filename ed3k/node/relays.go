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

// Only list relays that granted us a reservation on a live, outbound session.
func (n *Node) relayContacts(v6 bool) []kad.Contact {
	n.mu.Lock()
	defer n.mu.Unlock()
	var result []kad.Contact
	for _, c := range n.reservations {
		if c.Endpoint.Addr().Is6() != v6 {
			continue
		}
		if s := n.live[c]; s != nil && s.Context().Err() == nil {
			if observed, err := endpoint.UDP(s.RemoteAddr()); err == nil && observed == c.Endpoint {
				result = append(result, c)
				if len(result) == 2 {
					break
				}
			}
		}
	}
	return result
}

func (n *Node) sourcePeer() *wire.Peer {
	p := new(wire.Peer)
	for _, v6 := range []bool{false, true} {
		state := n.Observed(v6)
		if state.Endpoint.IsValid() {
			if v6 {
				p.Ep6 = endpoint.Append(nil, state.Endpoint)
			} else {
				p.Ep4 = endpoint.Append(nil, state.Endpoint)
			}
		}
		if state.Class == nat.Open {
			continue
		}
		var list []byte
		for _, c := range n.relayContacts(v6) {
			list = endpoint.Append(append(list, c.ID[:]...), c.Endpoint)
		}
		if v6 {
			p.Relays6 = list
		} else {
			p.Relays4 = list
		}
	}
	return p
}

func (n *Node) maintainRelays(ctx context.Context, retry map[kad.Contact]time.Time) {
	if n.config.Index {
		return
	}
	for c, until := range retry {
		if !time.Now().Before(until) {
			delete(retry, c)
		}
	}
	for _, v6 := range []bool{false, true} {
		if n.Observed(v6).Class == nat.Open {
			continue
		}
		candidates := append(slices.Clone(n.config.Indexes), n.routing.Table(v6).Closest(n.id, 16)...)
		held := n.relayContacts(v6)
		attempts := 0
		for _, c := range candidates {
			if len(held) >= 2 || attempts >= 4 || ctx.Err() != nil {
				break
			}
			if c.Endpoint.Addr().Is6() != v6 || time.Now().Before(retry[c]) || slices.ContainsFunc(held, func(old kad.Contact) bool { return old.ID == c.ID }) {
				continue
			}
			attempts++
			trial, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := n.ReserveRelay(trial, c)
			cancel()
			if err == nil {
				held = append(held, c)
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

func (n *Node) callback(ctx context.Context, id kad.ID, ep netip.AddrPort, r4, r6 []byte) (*protocol.Session, error) {
	trial, cancel := context.WithTimeout(ctx, 5*time.Second)
	s, err := n.Connect(trial, kad.Contact{ID: id, Endpoint: ep})
	cancel()
	if err == nil {
		return s, nil
	}
	for _, route := range n.routes(&wire.Peer{Id: id[:], Relays4: r4, Relays6: r6}) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		s, err = n.Punch(ctx, route.via, id)
		if err == nil {
			return s, nil
		}
	}
	return nil, err
}
