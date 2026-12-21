package node

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"sync"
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

// SourcesKeptError ends a Resume that left the file incomplete while
// sources over a dial limit were kept (ip-diversity.md §2.5: an address
// that would exceed a limit is not dialled, but kept and tried in a later
// hour). Resume does not wait for that hour: the caller resumes again from
// Retry on, with the same sources (review D1 item 1). It wraps the error of
// the download, so errors.Is(err, transfer.ErrIncomplete) holds.
type SourcesKeptError struct {
	// Sources are the kept sources' endpoints; a source known only by its
	// relays is counted in Kept but has none here.
	Sources []kad.Contact
	Kept    int       // kept sources, by node ID
	Retry   time.Time // when the first of them may be dialled
	Err     error
}

func (e *SourcesKeptError) Error() string {
	return fmt.Sprintf("%v; %d sources over a dial limit kept for a retry at %s", e.Err, e.Kept, e.Retry.Format(time.TimeOnly))
}

func (e *SourcesKeptError) Unwrap() error { return e.Err }

// Resume reopens the staging file's missing ranges from authenticated sources,
// dialled in parallel. A queued source comes back by itself at its own recheck
// time through Downloader.Redial (§12.5). A source over a dial limit is
// dialled within this Resume once the limit allows while other sources are
// still being dialled; once none is, it is kept: if the file stays
// incomplete, Resume returns a *SourcesKeptError.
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
	scope := fileScope(root)
	peers := sourcePeers(n.id, sources, routes)
	n.rememberRoutes(peers, scope)
	dials := n.dialSources(ctx, scope, peers)
	defer dials.stop()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var err error
	if len(dials.sessions) == 0 && dials.late == nil && size > 0 {
		err = transfer.ErrIncomplete
	} else {
		err = n.downloads.AssembleFrom(ctx, dials.sessions, dials.late, root, size, dst, legacy)
	}
	if !errors.Is(err, transfer.ErrIncomplete) || ctx.Err() != nil {
		return err
	}
	dials.stop()
	kept, retry := dials.keptSources()
	if len(kept) == 0 {
		return err
	}
	out := &SourcesKeptError{Kept: len(kept), Retry: retry, Err: err}
	for _, p := range kept {
		for _, ep := range p.eps {
			out.Sources = append(out.Sources, kad.Contact{ID: p.id, Endpoint: ep})
		}
	}
	return out
}

// sourceDials is what dialSources returns: the sessions that answered
// first, late ones to come, and the sources kept by a dial limit.
type sourceDials struct {
	sessions []*protocol.Session
	late     <-chan *protocol.Session
	// stop ends the dials still running; ended is closed once every dial
	// and kept source's wait ended.
	stop  context.CancelFunc
	ended chan struct{}

	mu    sync.Mutex
	kept  []*sourcePeer
	retry time.Time
}

func (d *sourceDials) keep(p *sourcePeer, until time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.kept = append(d.kept, p)
	if d.retry.IsZero() || until.Before(d.retry) {
		d.retry = until
	}
}

// keptSources waits until every dial ended and returns the sources kept by
// a dial limit, and when the first may be dialled.
func (d *sourceDials) keptSources() ([]*sourcePeer, time.Time) {
	<-d.ended
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.kept, d.retry
}

// dialGate tells kept sources when to stop waiting: once no source of the
// download is being dialled, no dial of its own can make room under its
// limits within the hour (review D1 item 1).
type dialGate struct {
	mu       sync.Mutex
	dialling int
	idle     chan struct{}
	isIdle   bool
}

func newDialGate(n int) *dialGate {
	g := &dialGate{dialling: n, idle: make(chan struct{})}
	if n == 0 {
		g.close()
	}
	return g
}

func (g *dialGate) close() {
	if !g.isIdle {
		g.isIdle = true
		close(g.idle)
	}
}

// pause ends one dial; false once no dial runs, so no wait.
func (g *dialGate) pause() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.dialling--; g.dialling <= 0 {
		g.close()
	}
	return !g.isIdle
}

// resume starts one dial again; false once no dial ran in between.
func (g *dialGate) resume() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.isIdle {
		return false
	}
	g.dialling++
	return true
}

// dialSources connects to the sources at once, each by the dial race and
// punch tries of §8.3 and §9.5, up to 16 of them. It returns the sessions
// that answered once every dial ended, 16 answered, or the gather time after
// the first answer: a connection idles out 30 s after its last packet and gets
// no PING before a file stream opens on it (§4.1), so the sessions that
// answered first must not wait for a slow punch (review N30). Dials still
// running go on: their sessions come on late, which is closed once they all
// ended or 16 answered in all, and nil when nothing is left to wait for. The
// dials and late end with ctx, or stop; no dial goes on once 16 answered or
// late is no longer read (review D1 item 9).
//
// Every address dialled counts under the dial limits of the file
// (ip-diversity.md §2.5): a source whose addresses are over a limit waits,
// and is dialled again once the budget changes or its retry time comes,
// while another source of the download is being dialled. Once none is, the
// waiting sources are kept for the caller, so false source records cannot
// aim more than a few attempts an hour at one address, nor hold a download
// for hours (review D1).
func (n *Node) dialSources(ctx context.Context, scope dialScope, peers []*sourcePeer) *sourceDials {
	dctx, stop := context.WithCancel(ctx)
	out := &sourceDials{stop: stop, ended: make(chan struct{})}
	results := make(chan *protocol.Session, len(peers))
	gate := newDialGate(len(peers))
	var wg sync.WaitGroup
	for _, p := range peers {
		wg.Go(func() {
			results <- n.reachSource(dctx, scope, p, gate, out)
		})
	}
	go func() { wg.Wait(); close(out.ended) }()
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
			stop()
			out.sessions = sessions
			return out
		}
	}
	out.sessions = sessions
	if pending == 0 || len(sessions) >= activeSources {
		stop()
		return out
	}
	late := make(chan *protocol.Session)
	seen := slices.Clone(sessions)
	go func() {
		defer close(late)
		defer stop()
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
				case <-dctx.Done():
					return
				}
			case <-dctx.Done():
				return
			}
		}
	}()
	out.late = late
	return out
}

const activeSources = 16 // sessions of one Assemble

// reachSource reaches one source; nil when it cannot be reached or ctx
// ends. While its addresses are over a dial limit it waits for a change
// of the budget or its retry time, as long as gate says another source is
// being dialled; then, or when ctx ends while it waits, it is kept in out.
func (n *Node) reachSource(ctx context.Context, scope dialScope, p *sourcePeer, gate *dialGate, out *sourceDials) *protocol.Session {
	budget := &n.traversal.budget
	for {
		changed := budget.changes()
		s, err := n.reachPeer(ctx, scope, p.id, p.eps, p.relays)
		if err == nil {
			gate.pause()
			return s
		}
		until, deferred := deferredUntil(err)
		if !deferred || ctx.Err() != nil {
			gate.pause()
			return nil
		}
		if !gate.pause() {
			out.keep(p, n.retryTime(scope, p, until))
			return nil
		}
		wait := until.Sub(budget.clock())
		if poll := n.traversal.timing.deferPoll; poll > 0 && poll < wait {
			wait = poll
		}
		timer := time.NewTimer(max(wait, 10*time.Millisecond))
		select {
		case <-timer.C:
		case <-changed:
		case <-gate.idle:
		case <-ctx.Done():
		}
		timer.Stop()
		if ctx.Err() != nil || !gate.resume() {
			out.keep(p, n.retryTime(scope, p, until))
			return nil
		}
	}
}

// retryTime returns when the first address of a kept source may be dialled
// for scope, as the budget stands now: the dials that blocked it may have
// ended since it was refused at until.
func (n *Node) retryTime(scope dialScope, p *sourcePeer, until time.Time) time.Time {
	budget := &n.traversal.budget
	var first time.Time
	check := func(ep netip.AddrPort, id kad.ID) {
		t := budget.clock()
		if at, ok := deferredUntil(budget.check(scope, ep, id)); ok {
			t = at
		}
		if first.IsZero() || t.Before(first) {
			first = t
		}
	}
	for _, ep := range p.eps {
		check(ep, p.id)
	}
	for _, r := range p.relays {
		check(r.Endpoint, r.ID)
	}
	if first.IsZero() {
		return until
	}
	return first
}

// sourceRoute is what a redial of a recent source uses: its relays and
// the file it was dialled for.
type sourceRoute struct {
	relays []kad.Contact
	scope  dialScope
	seq    uint64 // when remembered, in traversal.routeSeq
}

// routeEntry is one remembering of a route, in order; stale once the
// route was remembered again or forgotten.
type routeEntry struct {
	id  kad.ID
	seq uint64
}

// maxRoutes is how many sources' routes are remembered for redials.
const maxRoutes = 4096

// rememberRoutes keeps the relays and file of recent sources for redials.
// When full, the route remembered longest ago is forgotten, not all: the
// queued sources of other downloads keep their relays and file (review6
// dial low).
func (n *Node) rememberRoutes(peers []*sourcePeer, scope dialScope) {
	t := &n.traversal
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, p := range peers {
		if _, ok := t.routes[p.id]; !ok {
			for len(t.routes) >= maxRoutes && len(t.routeOrder) > 0 {
				e := t.routeOrder[0]
				t.routeOrder = t.routeOrder[1:]
				if r, ok := t.routes[e.id]; ok && r.seq == e.seq {
					delete(t.routes, e.id)
				}
			}
		}
		t.routeSeq++
		t.routes[p.id] = sourceRoute{slices.Clone(p.relays), scope, t.routeSeq}
		t.routeOrder = append(t.routeOrder, routeEntry{p.id, t.routeSeq})
	}
	if len(t.routeOrder) > 2*maxRoutes {
		// Drop the stale entries of routes remembered again.
		t.routeOrder = slices.DeleteFunc(t.routeOrder, func(e routeEntry) bool {
			return t.routes[e.id].seq != e.seq
		})
		t.routeOrder = slices.Clip(t.routeOrder)
	}
}

// redial brings a queued source back at its recheck time (§12.5): the
// peer at the address of the old connection and through its relays, which
// came from unsigned source records: counted under the file's dial limits
// (ip-diversity.md §2.5, review D1 item 5). A source not dialled for a
// file recently is redialled as a node.
func (n *Node) redial(ctx context.Context, old *protocol.Session) (*protocol.Session, error) {
	id := kad.ID(old.PeerNodeID())
	var eps []netip.AddrPort
	if ep, err := endpoint.UDP(old.RemoteAddr()); err == nil {
		eps = append(eps, ep)
	}
	n.traversal.mu.Lock()
	route := n.traversal.routes[id]
	n.traversal.mu.Unlock()
	return n.reachPeer(ctx, route.scope, id, eps, slices.Clone(route.relays))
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
