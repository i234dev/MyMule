package node

import (
	"context"
	"errors"
	"net/netip"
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
				if ip.Is6() != ipv6 || contact.ID == n.id || dialled[contact.ID] ||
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
