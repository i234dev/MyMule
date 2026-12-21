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
	asked := make(map[kad.ID]bool)
	if current.Endpoint.IsValid() {
		asked[current.ID] = true
	}
	extra := 0
	for _, c := range n.config.Indexes {
		if extra == maxExtraIndexes || ctx.Err() != nil {
			break
		}
		if asked[c.ID] {
			continue
		}
		asked[c.ID] = true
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
	sessions, late := n.dialSources(ctx, fileScope(root), peers)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if len(sessions) == 0 && late == nil && size > 0 {
		return transfer.ErrIncomplete
	}
	return n.downloads.AssembleFrom(ctx, sessions, late, root, size, dst, legacy)
}

// dialSources connects to the sources at once, each by the dial race and
// punch tries of §8.3 and §9.5, up to 16 of them. It returns the sessions
// that answered once every dial ended, 16 answered, or the gather time after
// the first answer: a connection idles out 30 s after its last packet and gets
// no PING before a file stream opens on it (§4.1), so the sessions that
// answered first must not wait for a slow punch (review N30). Dials still
// running go on: their sessions come on late, which is closed once they all
// ended or 16 answered in all, and nil when nothing is left to wait for. The
// dials and late end with ctx.
//
// Every address dialled counts under the dial limits of the file
// (ip-diversity.md §2.5): a source whose addresses are over a limit is
// kept and dialled again once one of them may be, so false source records
// cannot aim more than a few attempts an hour at one address (review D1).
func (n *Node) dialSources(ctx context.Context, scope dialScope, peers []*sourcePeer) ([]*protocol.Session, <-chan *protocol.Session) {
	results := make(chan *protocol.Session, len(peers))
	for _, p := range peers {
		go func() {
			results <- n.reachSource(ctx, scope, p)
		}()
	}
	var sessions []*protocol.Session
	var gather <-chan time.Time
	pending := len(peers)
collect:
	for pending > 0 && len(sessions) < activeSources {
		select {
		case s := <-results:
			pending--
			if s == nil || slices.Contains(sessions, s) {
				continue
			}
			sessions = append(sessions, s)
			if gather == nil {
				timer := time.NewTimer(n.traversal.timing.gather)
				defer timer.Stop()
				gather = timer.C
			}
		case <-gather:
			break collect
		case <-ctx.Done():
			return sessions, nil
		}
	}
	if pending == 0 || len(sessions) >= activeSources {
		return sessions, nil
	}
	late := make(chan *protocol.Session)
	seen := slices.Clone(sessions)
	go func() {
		defer close(late)
		for pending > 0 && len(seen) < activeSources {
			select {
			case s := <-results:
				pending--
				if s == nil || slices.Contains(seen, s) {
					continue
				}
				seen = append(seen, s)
				select {
				case late <- s:
				case <-ctx.Done():
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	return sessions, late
}

const activeSources = 16 // sessions of one Assemble

// reachSource reaches one source, waiting while its addresses are over a
// dial limit; nil when it cannot be reached or ctx ends.
func (n *Node) reachSource(ctx context.Context, scope dialScope, p *sourcePeer) *protocol.Session {
	for {
		s, err := n.reachPeer(ctx, scope, p.id, p.eps, p.relays)
		if err == nil {
			return s
		}
		until, deferred := deferredUntil(err)
		if !deferred || ctx.Err() != nil {
			return nil
		}
		wait := until.Sub(n.traversal.budget.clock())
		if poll := n.traversal.timing.deferPoll; poll > 0 && poll < wait {
			wait = poll
		}
		timer := time.NewTimer(max(wait, 10*time.Millisecond))
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return nil
		}
	}
}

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
	return n.reachPeer(ctx, dialScope{}, id, eps, relays)
}

// keptSession returns the session kept in place of old after old lost to
// a duplicate (§4.6), inbound or outbound, as protocol.Session.Kept finds
// it. The kept one may still be finishing its Hello, so it is waited for a
// few seconds. With none, old is returned while it is up: it stays usable
// when the kept connection closed first and old serves again.
func (n *Node) keptSession(ctx context.Context, old *protocol.Session) (*protocol.Session, error) {
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	kept, err := old.Kept(wait)
	if err == nil {
		return kept, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if old.Context().Err() == nil {
		return old, nil
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, protocol.ErrServeHere) || errors.Is(err, protocol.ErrSessionClosed) || errors.Is(err, protocol.ErrNotSuperseded) {
		return nil, transfer.ErrIncomplete
	}
	return nil, err
}
