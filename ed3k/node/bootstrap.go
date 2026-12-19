package node

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
)

// BootstrapFamily reports the authenticated seeds and verified routing
// contacts found for one address family.
type BootstrapFamily struct {
	Seeds   []kad.Contact
	Closest []kad.Result
}

// Bootstrap initializes the routing tables from operator-provided seed lists.
// Each list should already have been verified and sampled by kad.ReadNodeFile.
func (n *Node) Bootstrap(ctx context.Context, lists ...[]kad.Contact) ([2]BootstrapFamily, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	var result [2]BootstrapFamily
	var errs [2]error
	type completed struct {
		family int
		result BootstrapFamily
		err    error
	}
	done := make(chan completed, 2)
	for family := range result {
		go func() {
			out, err := n.bootstrapFamily(ctx, family == 1, lists)
			done <- completed{family, out, err}
		}()
	}
	for range result {
		f := <-done
		result[f.family], errs[f.family] = f.result, f.err
	}
	if len(result[0].Seeds)+len(result[1].Seeds) == 0 {
		return result, errors.Join(errors.New("ed3k: no bootstrap peer authenticated"), errs[0], errs[1])
	}
	return result, errors.Join(errs[0], errs[1])
}

func (n *Node) bootstrapFamily(ctx context.Context, ipv6 bool, lists [][]kad.Contact) (BootstrapFamily, error) {
	var out BootstrapFamily
	var observed netip.AddrPort
	dialled := make(map[kad.ID]bool)
	hosts := make(map[netip.Prefix]bool)
	positions := make([]int, len(lists))
	total := 0
	for len(out.Seeds) < 4 && total < 50 && ctx.Err() == nil {
		offered := false
		for i, list := range lists {
			if len(out.Seeds) == 4 || total == 50 {
				break
			}
			for positions[i] < min(len(list), 50) {
				contact := list[positions[i]]
				positions[i]++
				ip := contact.Endpoint.Addr()
				if ip.Is6() != ipv6 || contact.ID == n.id || n.ownEndpoint(contact.Endpoint) || dialled[contact.ID] ||
					!endpoint.Allowed(contact.Endpoint, n.config.NetworkName != "") {
					continue
				}
				hostBits := 32
				if ipv6 {
					hostBits = 64
					if n.config.NetworkName != "" && endpoint.Private(ip) {
						hostBits = 128
					}
				}
				host := netip.PrefixFrom(ip, hostBits).Masked()
				if hosts[host] {
					continue
				}
				hosts[host], dialled[contact.ID] = true, true
				total++
				offered = true
				dial, stop := context.WithTimeout(ctx, 5*time.Second)
				session, err := n.Connect(dial, contact)
				stop()
				if err != nil {
					break
				}
				out.Seeds = append(out.Seeds, contact)
				hello := session.PeerHello()
				if !observed.IsValid() && hello.Caps&1 != 0 && hello.Nat == 1 {
					if ep, err := endpoint.Parse(hello.Observed); err == nil && ep.Addr().Is6() == ipv6 &&
						endpoint.Allowed(ep, n.config.NetworkName != "") {
						observed = ep
					}
				}
				break
			}
		}
		if !offered {
			break
		}
	}
	if len(out.Seeds) == 0 {
		return out, ctx.Err()
	}
	status := n.observed.State(ipv6, time.Now())
	targets := []kad.ID{n.id}
	if status.Endpoint.IsValid() {
		targets[0] = kad.RoutingID(n.id, status.Endpoint.Addr(), n.config.NetworkName != "")
	} else if observed.IsValid() {
		t := kad.RoutingID(n.id, observed.Addr(), n.config.NetworkName != "")
		n.routing.Table(ipv6).SetAddress(observed)
		first, second := t, t
		first[0] ^= 0x80
		second[0] ^= 0x40
		targets = []kad.ID{t, first, second}
	}
	for _, target := range targets {
		contacts, err := n.Lookup(ctx, &wire.KadRequest{Target: target[:]}, ipv6, out.Seeds)
		out.Closest = append(out.Closest, contacts...)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

// ownEndpoint reports one of this node's adopted public endpoints: a list it
// wrote itself names it, and such an entry is never dialled (bootstrap.md §4).
func (n *Node) ownEndpoint(ep netip.AddrPort) bool {
	if ep == n.config.Address4 || ep == n.config.Address6 {
		return true
	}
	state := n.observed.State(ep.Addr().Is6(), time.Now())
	return state.Endpoint.IsValid() && state.Endpoint == ep
}

// joinState carries first contact between rounds of Maintain.
type joinState struct {
	next, nextFetch time.Time
	delay           time.Duration // rejoin back-off
	fetched         [][]kad.Contact
	seeds           []kad.Contact // seeds of earlier first contacts, newest first
}

// rejoinList is the one more list of a rejoin (bootstrap.md §4.1, review
// K11): the contacts dropped for failed attempts, newest first, then the
// seeds of earlier first contacts, at most 200.
func (n *Node) rejoinList(js *joinState) []kad.Contact {
	list := append(n.routing.Table(false).Dropped(), n.routing.Table(true).Dropped()...)
	for _, c := range js.seeds {
		if !slices.Contains(list, c) {
			list = append(list, c)
		}
	}
	return list[:min(len(list), 200)]
}

// noteSeeds remembers the seeds a first contact authenticated.
func (js *joinState) noteSeeds(result [2]BootstrapFamily) {
	for _, family := range result {
		for _, c := range family.Seeds {
			js.seeds = slices.DeleteFunc(js.seeds, func(old kad.Contact) bool { return old == c })
			js.seeds = slices.Insert(js.seeds, 0, c)
		}
	}
	js.seeds = js.seeds[:min(len(js.seeds), 200)]
}

// verifiedContacts counts routing-table contacts of both families, up to 10
// each: every table contact is a verified ROUTER (§10.2).
func (n *Node) verifiedContacts() int {
	return len(n.routing.Table(false).Closest(n.id, 10)) + len(n.routing.Table(true).Closest(n.id, 10))
}

// firstContact tries saved contacts, the shipped seeds and earlier lists,
// then fetches node lists when the table still holds fewer than 10 verified
// ROUTER contacts, at most once per 6 h (bootstrap.md §1, review K11): a
// seed that answers no longer prevents the fetch.
func (n *Node) firstContact(ctx context.Context, d Discovery, js *joinState, cached []kad.Contact, warn func(error)) {
	lists := append([][]kad.Contact{cached, d.Seeds}, js.fetched...)
	if rejoin := n.rejoinList(js); len(rejoin) > 0 {
		lists = append(lists, rejoin)
	}
	result, err := n.Bootstrap(ctx, lists...)
	js.noteSeeds(result)
	now := time.Now()
	if n.verifiedContacts() < 10 && len(d.Sources) > 0 && !now.Before(js.nextFetch) {
		js.nextFetch = now.Add(6 * time.Hour)
		var fresh [][]kad.Contact
		for _, i := range rand.Perm(len(d.Sources)) {
			contacts, e := n.fetchVia(ctx, d.Sources[i], d.Proxy)
			warn(e)
			if len(contacts) > 0 {
				fresh = append(fresh, contacts)
			}
			if len(fresh) == 2 || ctx.Err() != nil {
				break
			}
		}
		if len(fresh) > 0 {
			js.fetched = fresh
			result, e := n.Bootstrap(ctx, fresh...)
			js.noteSeeds(result)
			err = errors.Join(err, e)
			if n.verifiedContacts() > 0 {
				err = nil
			}
		}
	}
	warn(err)
	js.next = time.Now().Add(js.delay)
	js.delay = min(6*time.Hour, max(15*time.Minute, js.delay*2))
}
