package node

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/kad"
	"mymule/ed3k/nat"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transfer"
)

// kadRouter reports whether this node's Hello in a family says ROUTER and
// nat = 1: only then is it responsible for Kad targets (§10.3). It follows
// whatever hello() advertises, so the ROUTER bit is decided in one place.
func (n *Node) kadRouter(ipv6 bool) bool {
	hello := n.hello(ipv6)
	return hello.Caps&1 != 0 && hello.Nat == 1
}

// ErrNoIndex reports that no listed index node may be used right now: every
// one is unreachable and inside its redial back-off (§11).
var ErrNoIndex = errors.New("ed3k: no index node reachable")

// ErrSourceHeld reports that SOURCE records are held back because every
// family is proven closed and no relay is held (§10.4 Unreachable source).
var ErrSourceHeld = errors.New("ed3k: unreachable source, SOURCE records held")

// ErrSourceBusy reports a SOURCE record the index node answered BUSY: neither
// stored nor refused, offered again after 10 min (§10.8 Publisher).
var ErrSourceBusy = errors.New("ed3k: index node busy, SOURCE record not stored")

func (n *Node) index(ctx context.Context, c kad.Contact, r *wire.KadRequest) (*wire.KadAnswer, error) {
	a, _, err := n.indexPage(ctx, c, r)
	return a, err
}

// indexPage is index that also returns how many records the index node
// sent, before any was dropped here (kad.QueryIndexPage).
func (n *Node) indexPage(ctx context.Context, c kad.Contact, r *wire.KadRequest) (*wire.KadAnswer, int, error) {
	return n.routing.QueryIndexPage(ctx, r, c, func(ctx context.Context, c kad.Contact) (*protocol.Session, func(), error) {
		s, err := n.Connect(ctx, c)
		return s, nil, err
	})
}

// unreachableIndex tells an index node that could not be used, or refused
// this client with Error{DENIED}, from one that answered: a KadAnswer of any
// content, Error{BUSY} or another Error is no failed try (§11).
func unreachableIndex(err error) bool {
	var remote *protocol.RemoteError
	var busy *kad.IndexBusyError
	switch {
	case err == nil, errors.Is(err, protocol.ErrBodyBudget), errors.Is(err, kad.ErrIndexNotResponsible), errors.As(err, &busy):
		return false
	case errors.As(err, &remote):
		return remote.Code == wire.Error_DENIED
	}
	return true
}

// indexRequest sends r to the one index node in use, moving on to the next
// listed one while the current one is unreachable or refuses this client
// (§11 One index node at a time). Each listed index node is asked at most
// once: one that answered, BUSY included, stays in use (review K17). It
// returns the index node that answered.
func (n *Node) indexRequest(ctx context.Context, r *wire.KadRequest) (*wire.KadAnswer, kad.Contact, error) {
	a, c, _, err := n.indexRequestPage(ctx, r)
	return a, c, err
}

// indexRequestPage is indexRequest that also returns the record count of
// indexPage.
func (n *Node) indexRequestPage(ctx context.Context, r *wire.KadRequest) (*wire.KadAnswer, kad.Contact, int, error) {
	var failures []error
	asked := make(map[kad.ID]bool)
	for {
		c, ok := n.routing.PickIndex(n.config.Indexes, time.Now())
		if !ok || asked[c.ID] {
			break
		}
		asked[c.ID] = true
		answer, raw, err := n.indexPage(ctx, c, r)
		if !unreachableIndex(err) || ctx.Err() != nil {
			return answer, c, raw, err
		}
		failures = append(failures, err)
	}
	return nil, kad.Contact{}, 0, errors.Join(append(failures, ErrNoIndex)...)
}

// provenClosed applies §10.4: a family is proven closed when it is not open
// and either symmetric or a ReachTest there asked a prober and no PROBE came.
func (n *Node) provenClosed(ipv6 bool, state nat.State, now time.Time) bool {
	switch {
	case state.Class == nat.Open:
		return false
	case state.Class == nat.Symmetric:
		return true
	}
	return n.observed.ProvenClosed(ipv6, now)
}

// sourceFamily reports whether the node takes part in a family (NAT
// observation knows something of it, or the routing table holds a contact of
// it) and whether that family is proven closed. An unknown family never
// holds records back.
func (n *Node) sourceFamily(ipv6 bool, now time.Time) (part, closed bool) {
	state := n.observed.State(ipv6, now)
	if state.Class == nat.Unknown && !state.Endpoint.IsValid() && !state.Address.IsValid() &&
		len(n.routing.Table(ipv6).Closest(n.id, 1)) == 0 {
		return false, false
	}
	return true, n.provenClosed(ipv6, state, now)
}

// familyStatus is sourceFamily; tests replace it, having no way to make a
// loopback observer symmetric.
var familyStatus = (*Node).sourceFamily

// unreachableSource applies §10.4 Unreachable source: no relay reservation
// held and every family the node takes part in proven closed.
func (n *Node) unreachableSource() bool {
	if len(n.heldRelays()) > 0 {
		return false
	}
	now := time.Now()
	families := 0
	for _, v6 := range []bool{false, true} {
		part, closed := familyStatus(n, v6, now)
		if !part {
			continue
		}
		families++
		if !closed {
			return false
		}
	}
	return families > 0
}

// Announce stores the file's SOURCE record at the index node in use. Index
// nodes learn the source address from the authenticated connection.
func (n *Node) Announce(ctx context.Context, root filehash.Digest) error {
	if len(n.config.Indexes) == 0 {
		return nil
	}
	if n.unreachableSource() {
		return ErrSourceHeld
	}
	r := &wire.KadRequest{Kind: wire.Kind_SOURCE, Target: root[:16], Store: &wire.Store{Source: n.sourcePeer()}}
	if name := n.sourceName(root); name != "" {
		// Without also the record is replaced whole: without its name, one
		// stored through Kad at the same node would lose it (§10.3).
		r.Store.FileNames = []string{name}
	}
	answer, _, err := n.indexRequest(ctx, r)
	if err == nil && (len(answer.Results) > 1 || len(answer.Results) == 1 && answer.Results[0] != wire.StoreResult_STORED) {
		err = errors.New("ed3k: source declined")
		if answer.Results[0] == wire.StoreResult_BUSY {
			err = ErrSourceBusy
		}
	}
	return err
}

// Coalesce address and reservation changes without blocking the network
// loop; the index node and the Kad publisher each get the signal.
func (n *Node) refreshShares() {
	for _, c := range []chan struct{}{n.refresh, n.kadRefresh} {
		select {
		case c <- struct{}{}:
		default:
		}
	}
}

// restoreSchedule paces the re-stores after an own Peer change (§10.4 Own
// address changed): the first at once, each further one 10 min after the
// last has ended (review router 9), the wait doubling up to 4 h, back to
// 10 min after 4 h without a change. A change during a re-store or the
// wait is deferred to its end, not dropped.
type restoreSchedule struct {
	pending    bool
	running    bool
	next       time.Time
	wait       time.Duration
	lastChange time.Time
}

const (
	restoreMin = 10 * time.Minute
	restoreMax = 4 * time.Hour
)

func (s *restoreSchedule) change(now time.Time) {
	if s.wait == 0 || !s.lastChange.IsZero() && now.Sub(s.lastChange) >= restoreMax {
		s.wait, s.next = restoreMin, time.Time{}
	}
	s.lastChange, s.pending = now, true
}

func (s *restoreSchedule) ready(now time.Time) bool {
	return s.pending && !s.running && !now.Before(s.next)
}

// start begins a re-store; done ends it, and the wait for the next one
// runs from then.
func (s *restoreSchedule) start() { s.pending, s.running = false, true }

func (s *restoreSchedule) done(now time.Time) {
	s.running = false
	s.next = now.Add(s.wait)
	s.wait = min(2*s.wait, restoreMax)
}

// advertiseState is what Advertise remembers between rounds.
type advertiseState struct {
	names  map[filehash.Digest]map[string]nameDue
	busy   map[filehash.Digest]time.Time // SOURCE answered BUSY or Error{BUSY}: repeated then (§10.8, §11)
	index  kad.ID                        // index node the last round stored at
	stored bool
	held   bool // SOURCE records held back (§10.4 Unreachable source)
	failed bool // the index node in use became unreachable during the round
}

// advertiseInterval is the time between two rounds of Advertise.
const advertiseInterval = 4 * time.Hour

// nameDue reports a keyword record to store in a round: one never stored,
// a retry whose time has come, or a renewal falling due before the next
// round, so that none lapses between two rounds (§10.3, review K18).
func (st *advertiseState) nameDue(root filehash.Digest, word string, now, nextRound time.Time) bool {
	d, ok := st.names[root][word]
	switch {
	case !ok:
		return true
	case d.renew:
		return d.at.Before(nextRound)
	}
	return !now.Before(d.at)
}

// retryDue reports a keyword or SOURCE retry (BUSY) whose time has come.
func (st *advertiseState) retryDue(now time.Time) bool {
	for _, at := range st.busy {
		if !now.Before(at) {
			return true
		}
	}
	for _, words := range st.names {
		for _, d := range words {
			if !d.renew && !now.Before(d.at) {
				return true
			}
		}
	}
	return false
}

// advertiseRound stores what is due at the index node in use: keyword
// records by their own times and every SOURCE record, or in a retry round
// only those answered BUSY whose retry time has come.
func (n *Node) advertiseRound(ctx context.Context, roots []filehash.Digest, st *advertiseState, report func(error), nextRound time.Time, retry bool) {
	c, ok := n.routing.PickIndex(n.config.Indexes, time.Now())
	if ok && st.stored && c.ID != st.index {
		// Moving to another index node stores the records there at once (§11).
		clear(st.names)
	}
	if !retry {
		st.held = false
	}
	st.failed = false
	for _, root := range roots {
		if ctx.Err() != nil || n.ctx.Err() != nil {
			return
		}
		if n.uploads.Info(root) == nil {
			continue
		}
		if n.config.PublishNames {
			now := time.Now()
			next, err := n.publishNames(ctx, root, func(word string) bool { return st.nameDue(root, word, now, nextRound) })
			if st.names[root] == nil {
				st.names[root] = make(map[string]nameDue)
			}
			for word, d := range next {
				st.names[root][word] = d
			}
			if err != nil {
				st.failed = st.failed || errors.Is(err, ErrNoIndex) || unreachableIndex(err)
				if report != nil {
					report(err)
				}
			}
		}
		if at, busy := st.busy[root]; retry && (!busy || time.Now().Before(at)) {
			continue
		}
		delete(st.busy, root)
		err := n.Announce(ctx, root)
		var remote *protocol.RemoteError
		var busy *kad.IndexBusyError
		switch {
		case errors.As(err, &busy):
			st.busy[root] = busy.Until
		case errors.As(err, &remote) && remote.Code == wire.Error_BUSY:
			st.busy[root] = time.Now().Add(remote.RetryDelay(0))
		case errors.Is(err, ErrSourceBusy):
			st.busy[root] = time.Now().Add(restoreMin)
		case errors.Is(err, ErrSourceHeld):
			st.held = true
		case err != nil:
			st.failed = st.failed || unreachableIndex(err)
			if report != nil {
				report(err)
			}
		}
	}
	if ok {
		st.index, st.stored = c.ID, true
	}
}

// Advertise publishes and refreshes shares for the lifetime of the supplied
// context: in Kad by the store walk of §10.4, with no index node needed,
// and at the index node in use when index nodes are configured (§11).
// Files shared or unshared meanwhile with AddShare and RemoveShare are
// published at once, out of turn, or no longer renewed (§10.4).
func (n *Node) Advertise(ctx context.Context, roots []filehash.Digest, report func(error)) {
	kadShares := n.watchShares()
	defer n.unwatchShares(kadShares)
	if len(n.config.Indexes) > 0 {
		indexShares := n.watchShares()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer n.unwatchShares(indexShares)
			n.advertiseIndex(ctx, slices.Clone(roots), indexShares, report)
		}()
		defer func() { <-done }()
	}
	n.advertiseKad(ctx, roots, kadShares, report)
}

// advertiseIndex refreshes shares at the index node in use (§11).
func (n *Node) advertiseIndex(ctx context.Context, roots []filehash.Digest, shares *shareQueue, report func(error)) {
	st := &advertiseState{names: make(map[filehash.Digest]map[string]nameDue), busy: make(map[filehash.Digest]time.Time)}
	var restore restoreSchedule
	// last is the own Peer of the last full round, or the last change: a
	// signal re-stores only when the Peer really differs from it (§10.4
	// Own address changed, review router 1).
	var last *wire.Peer
	ticker := time.NewTicker(advertiseInterval)
	defer ticker.Stop()
	nextRound := time.Now().Add(advertiseInterval)
	poll := time.NewTicker(30 * time.Second)
	defer poll.Stop()
	due := true
	for {
		now := time.Now()
		if due || restore.ready(now) {
			restoring := restore.ready(now)
			if restoring {
				restore.start()
			} else {
				restore.pending = false
			}
			last = n.sourcePeer()
			n.advertiseRound(ctx, roots, st, report, nextRound, false)
			if restoring {
				restore.done(time.Now())
			}
			due = false
		} else if st.retryDue(now) {
			n.advertiseRound(ctx, roots, st, report, nextRound, true)
		}
		select {
		case <-ctx.Done():
			return
		case <-n.ctx.Done():
			return
		case now := <-ticker.C:
			due = true
			nextRound = now.Add(advertiseInterval)
		case <-n.refresh:
			if current := n.sourcePeer(); peerChanged(last, current) {
				last = current
				restore.change(time.Now())
			}
		case <-shares.wake:
			// A new file goes out at once, out of turn (§10.4); a removed
			// one is no longer renewed.
			var added []filehash.Digest
			for _, c := range shares.take() {
				roots = slices.DeleteFunc(roots, func(r filehash.Digest) bool { return r == c.root })
				delete(st.names, c.root)
				delete(st.busy, c.root)
				added = slices.DeleteFunc(added, func(r filehash.Digest) bool { return r == c.root })
				if c.add {
					roots = append(roots, c.root)
					added = append(added, c.root)
				}
			}
			if len(added) > 0 {
				n.advertiseRound(ctx, added, st, report, nextRound, false)
			}
		case <-poll.C:
			// Held records go out once a relay is held or a family is no
			// longer proven closed; a round that lost its index node is
			// repeated at the next one that can be used.
			if st.held && !n.unreachableSource() {
				due = true
			}
			if c, ok := n.routing.PickIndex(n.config.Indexes, time.Now()); st.failed && ok && c.ID != st.index {
				due = true
			}
		}
	}
}

// shareChange is a file AddShare added or RemoveShare removed.
type shareChange struct {
	root filehash.Digest
	add  bool
}

// shareQueue hands share changes to one running publisher, in order and
// without blocking the caller.
type shareQueue struct {
	mu      sync.Mutex
	changes []shareChange
	wake    chan struct{}
}

func (q *shareQueue) push(c shareChange) {
	q.mu.Lock()
	q.changes = append(q.changes, c)
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *shareQueue) take() []shareChange {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := q.changes
	q.changes = nil
	return out
}

func (n *Node) watchShares() *shareQueue {
	q := &shareQueue{wake: make(chan struct{}, 1)}
	n.shareMu.Lock()
	defer n.shareMu.Unlock()
	if n.shareWatch == nil {
		n.shareWatch = make(map[*shareQueue]bool)
	}
	n.shareWatch[q] = true
	return q
}

func (n *Node) unwatchShares(q *shareQueue) {
	n.shareMu.Lock()
	defer n.shareMu.Unlock()
	delete(n.shareWatch, q)
}

func (n *Node) shareChanged(c shareChange) {
	n.shareMu.Lock()
	defer n.shareMu.Unlock()
	for q := range n.shareWatch {
		q.push(c)
	}
}

// AddShare shares file and has every running Advertise publish it at once,
// out of turn (§10.4 A new file is stored at once), with no restart of
// Advertise.
func (n *Node) AddShare(file *transfer.SharedFile) {
	n.Share(file)
	n.shareChanged(shareChange{root: file.Root(), add: true})
}

// RemoveShare stops sharing root; running Advertise calls no longer renew
// its records, which run out (§10.4).
func (n *Node) RemoveShare(root filehash.Digest) {
	n.Unshare(root)
	n.shareChanged(shareChange{root: root})
}
