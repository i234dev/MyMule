package node

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transfer"
)

// Sources asks both routing tables for direct sources. Every resulting
// candidate still has to authenticate before any data is requested.
func (n *Node) Sources(ctx context.Context, root filehash.Digest) ([]kad.Contact, error) {
	contacts, _, err := n.discover(ctx, root)
	return contacts, err
}

func (n *Node) discover(ctx context.Context, root filehash.Digest) ([]kad.Contact, []relayRoute, error) {
	var routes []relayRoute
	seen := map[kad.Contact]bool{}
	var out []kad.Contact
	indexed, errs := n.indexSources(ctx, root)
	for _, v6 := range []bool{false, true} {
		results, err := n.Lookup(ctx, &wire.KadRequest{Kind: wire.Kind_SOURCE, Target: root[:16], Search: &wire.Query{}}, v6, nil)
		if err != nil {
			errs = append(errs, err)
		}
		if !v6 {
			results = append(results, indexed...)
		}
		for _, r := range results {
			for _, p := range r.Answer.Sources {
				if len(p.Id) != 16 || kad.ID(p.Id) == n.id {
					continue
				}
				if len(routes) < 48 {
					routes = append(routes, n.routes(p)...)
				}
				for _, raw := range [][]byte{p.Ep6, p.Ep4} {
					ep, err := endpoint.Parse(raw)
					if err != nil || !endpoint.Allowed(ep, n.config.NetworkName != "") {
						continue
					}
					c := kad.Contact{ID: kad.ID(p.Id), Endpoint: ep}
					if !seen[c] {
						out = append(out, c)
						seen[c] = true
					}
				}
			}
		}
	}
	return out, routes, errors.Join(errs...)
}

// maxExtraIndexes is how many listed index nodes a search asks besides the
// one in use (§11 What a searcher sees, 3).
const maxExtraIndexes = 3

// indexSources asks the index node in use for the file's sources, and up to
// 3 further listed index nodes (§11, review K13). An index node inside its
// redial back-off or its retry_after is not asked and does not count.
func (n *Node) indexSources(ctx context.Context, root filehash.Digest) ([]kad.Result, []error) {
	if len(n.config.Indexes) == 0 {
		return nil, nil
	}
	r := &wire.KadRequest{Kind: wire.Kind_SOURCE, Target: root[:16], Search: &wire.Query{}}
	var results []kad.Result
	var errs []error
	answer, current, err := n.indexRequest(ctx, r)
	if err == nil {
		results = append(results, kad.Result{Contact: current, Answer: answer})
	} else {
		errs = append(errs, err)
	}
	extra := 0
	for _, c := range n.config.Indexes {
		if extra == maxExtraIndexes || ctx.Err() != nil {
			break
		}
		if err == nil && c.ID == current.ID {
			continue
		}
		answer, e := n.index(ctx, c, r)
		var busy *kad.IndexBusyError
		if errors.Is(e, kad.ErrIndexBackoff) || errors.As(e, &busy) {
			continue
		}
		extra++
		if e != nil {
			errs = append(errs, e)
			continue
		}
		results = append(results, kad.Result{Contact: c, Answer: answer})
	}
	return results, errs
}

type sourcePeer struct {
	id     kad.ID
	eps    []netip.AddrPort
	relays []kad.Contact
}

// sourcePeers groups direct endpoints and relay routes by node ID, in the
// order found, among the first 48 contacts; at most relaysPerPeer relays
// each.
func sourcePeers(self kad.ID, contacts []kad.Contact, routes []relayRoute) []*sourcePeer {
	var out []*sourcePeer
	byID := map[kad.ID]*sourcePeer{}
	get := func(id kad.ID) *sourcePeer {
		if p := byID[id]; p != nil {
			return p
		}
		p := &sourcePeer{id: id}
		byID[id] = p
		out = append(out, p)
		return p
	}
	for _, c := range contacts[:min(48, len(contacts))] {
		if c.ID == self {
			continue
		}
		if p := get(c.ID); !slices.Contains(p.eps, c.Endpoint) {
			p.eps = append(p.eps, c.Endpoint)
		}
	}
	for _, r := range routes {
		if r.target == self {
			continue
		}
		// Relays of one peer merged over its records stay bounded: a
		// forged record cannot add Punches to every try (review N22).
		if p := get(r.target); len(p.relays) < relaysPerPeer && !slices.Contains(p.relays, r.via) {
			p.relays = append(p.relays, r.via)
		}
	}
	return out
}

// Resume reopens the staging file's missing ranges from authenticated sources,
// dialled in parallel. A queued source comes back by itself at its own recheck
// time through Downloader.Redial (§12.5).
func (n *Node) Resume(ctx context.Context, sources []kad.Contact, root filehash.Digest, size uint64, dst transfer.Storage, legacy io.ReaderAt) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(n.ctx, cancel)
	defer stop()
	var routes []relayRoute
	if len(sources) == 0 && size > 0 {
		var err error
		sources, routes, err = n.discover(ctx, root)
		if err != nil && len(sources) == 0 && len(routes) == 0 {
			return err
		}
	}
	peers := sourcePeers(n.id, sources, routes)
	n.rememberRoutes(peers)
	sessions := n.dialSources(ctx, peers)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if len(sessions) == 0 && size > 0 {
		return transfer.ErrIncomplete
	}
	return n.downloads.Assemble(ctx, sessions, root, size, dst, legacy)
}

// dialSources connects to the sources at once, each by the dial race and
// punch tries of §8.3 and §9.5, and keeps the first 16 that answer.
func (n *Node) dialSources(ctx context.Context, peers []*sourcePeer) []*protocol.Session {
	results := make(chan *protocol.Session, len(peers))
	for _, p := range peers {
		go func() {
			s, err := n.reachPeer(ctx, p.id, p.eps, p.relays)
			if err != nil {
				s = nil
			}
			results <- s
		}()
	}
	var sessions []*protocol.Session
	for range peers {
		if s := <-results; s != nil && len(sessions) < activeSources && !slices.Contains(sessions, s) {
			sessions = append(sessions, s)
		}
	}
	return sessions
}

const activeSources = 16 // sessions of one Assemble

// rememberRoutes keeps the relays of recent sources for redials.
func (n *Node) rememberRoutes(peers []*sourcePeer) {
	n.traversal.mu.Lock()
	defer n.traversal.mu.Unlock()
	for _, p := range peers {
		if len(p.relays) == 0 {
			continue
		}
		if len(n.traversal.routes) >= 4096 {
			clear(n.traversal.routes)
		}
		n.traversal.routes[p.id] = slices.Clone(p.relays)
	}
}

// redial brings a queued source back at its recheck time (§12.5): the
// peer at the address of the old connection and through its relays.
func (n *Node) redial(ctx context.Context, old *protocol.Session) (*protocol.Session, error) {
	id := kad.ID(old.PeerNodeID())
	var eps []netip.AddrPort
	if ep, err := endpoint.UDP(old.RemoteAddr()); err == nil {
		eps = append(eps, ep)
	}
	n.traversal.mu.Lock()
	relays := slices.Clone(n.traversal.routes[id])
	n.traversal.mu.Unlock()
	return n.reachPeer(ctx, id, eps, relays)
}

// keptSession finds the connection kept in place of old after old lost to
// a duplicate (§4.6): same peer and family, inbound or outbound, alive and
// not superseded itself. The kept one may still be finishing its Hello, so
// it is looked for a few seconds. With none, old is returned while it is
// up: it stays usable when the kept connection closed first.
func (n *Node) keptSession(ctx context.Context, old *protocol.Session) (*protocol.Session, error) {
	peer := old.PeerNodeID()
	family := func(s *protocol.Session) bool {
		a, errA := endpoint.UDP(s.RemoteAddr())
		b, errB := endpoint.UDP(old.RemoteAddr())
		return errA == nil && errB == nil && a.Addr().Is4() == b.Addr().Is4()
	}
	usable := func(s *protocol.Session) bool {
		if s == old || s.PeerNodeID() != peer || s.Context().Err() != nil || !family(s) {
			return false
		}
		select {
		case <-s.Superseded():
			return false
		default:
			return true
		}
	}
	find := func() *protocol.Session {
		n.mu.Lock()
		defer n.mu.Unlock()
		for _, s := range n.live {
			if usable(s) {
				return s
			}
		}
		for s := range n.inbound {
			if usable(s) {
				return s
			}
		}
		return nil
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	give := time.After(5 * time.Second)
	for {
		if s := find(); s != nil {
			return s, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-give:
			if old.Context().Err() == nil {
				return old, nil
			}
			return nil, transfer.ErrIncomplete
		case <-ticker.C:
		}
	}
}
