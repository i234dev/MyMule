package node

import (
	"context"
	"errors"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/kad"
	"mymule/ed3k/nat"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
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

func (n *Node) index(ctx context.Context, c kad.Contact, r *wire.KadRequest) (*wire.KadAnswer, error) {
	answer, err := n.routing.QueryIndex(ctx, r, c, func(ctx context.Context, c kad.Contact) (*protocol.Session, func(), error) {
		s, err := n.Connect(ctx, c)
		return s, nil, err
	})
	var remote *protocol.RemoteError
	if errors.As(err, &remote) && remote.RetryAfter > 0 {
		n.routing.IndexRetryAfter(c.ID, time.Now().Add(remote.RetryAfter))
	}
	return answer, err
}

// unreachableIndex tells an index node that could not be used from one that
// answered (an Error answer or an answer refusing records).
func unreachableIndex(err error) bool {
	var remote *protocol.RemoteError
	return err != nil && !errors.As(err, &remote)
}

// indexRequest sends r to the one index node in use, moving on to the next
// listed one while the current one is unreachable (§11 One index node at a
// time). It returns the index node that answered.
func (n *Node) indexRequest(ctx context.Context, r *wire.KadRequest) (*wire.KadAnswer, kad.Contact, error) {
	var failures []error
	for range n.config.Indexes {
		c, ok := n.routing.PickIndex(n.config.Indexes, time.Now())
		if !ok {
			break
		}
		answer, err := n.index(ctx, c, r)
		if !unreachableIndex(err) || ctx.Err() != nil {
			return answer, c, err
		}
		failures = append(failures, err)
	}
	return nil, kad.Contact{}, errors.Join(append(failures, ErrNoIndex)...)
}

// closedReporter is the NAT query §10.4 needs: a family is proven closed when
// it is not open and either symmetric or a ReachTest there asked a prober and
// no PROBE came. nat.Observer may implement it; until it does, only the
// symmetric class counts as proven closed.
type closedReporter interface {
	ProvenClosed(ipv6 bool, now time.Time) bool
}

func (n *Node) provenClosed(ipv6 bool, state nat.State, now time.Time) bool {
	switch {
	case state.Class == nat.Open:
		return false
	case state.Class == nat.Symmetric:
		return true
	}
	if r, ok := any(&n.observed).(closedReporter); ok {
		return r.ProvenClosed(ipv6, now)
	}
	return false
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
	if len(n.relayContacts(false))+len(n.relayContacts(true)) > 0 {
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
	answer, _, err := n.indexRequest(ctx, r)
	if err == nil && (len(answer.Results) > 1 || len(answer.Results) == 1 && answer.Results[0] != wire.StoreResult_STORED) {
		err = errors.New("ed3k: source declined")
	}
	return err
}

// Coalesce address and reservation changes without blocking the network loop.
func (n *Node) refreshShares() {
	select {
	case n.refresh <- struct{}{}:
	default:
	}
}

// restoreSchedule paces the re-stores after an own Peer change (§10.4 Own
// address changed): the first at once, each further one 10 min after the
// last, the wait doubling up to 4 h, back to 10 min after 4 h without a
// change. A change during the wait is deferred to its end, not dropped.
type restoreSchedule struct {
	pending    bool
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

func (s *restoreSchedule) ready(now time.Time) bool { return s.pending && !now.Before(s.next) }

func (s *restoreSchedule) done(now time.Time) {
	s.pending = false
	s.next = now.Add(s.wait)
	s.wait = min(2*s.wait, restoreMax)
}

// advertiseState is what Advertise remembers between rounds.
type advertiseState struct {
	nextName map[filehash.Digest]time.Time
	index    kad.ID // index node the last round stored at
	stored   bool
	held     bool // SOURCE records held back (§10.4 Unreachable source)
	failed   bool // the index node in use became unreachable during the round
}

func (n *Node) advertiseRound(ctx context.Context, roots []filehash.Digest, st *advertiseState, report func(error)) {
	c, ok := n.routing.PickIndex(n.config.Indexes, time.Now())
	if ok && st.stored && c.ID != st.index {
		// Moving to another index node stores the records there at once (§11).
		clear(st.nextName)
	}
	st.held, st.failed = false, false
	for _, root := range roots {
		if ctx.Err() != nil || n.ctx.Err() != nil {
			return
		}
		if n.uploads.Info(root) == nil {
			continue
		}
		if n.config.PublishNames && !time.Now().Before(st.nextName[root]) {
			if err := n.PublishName(ctx, root); err == nil {
				// Stored again a few hours before expires (§10.3, 2 h).
				now := time.Now()
				st.nextName[root] = now.Add(keywordExpiry(now) - 2*time.Hour)
			} else {
				st.failed = st.failed || errors.Is(err, ErrNoIndex) || unreachableIndex(err)
				if report != nil {
					report(err)
				}
			}
		}
		err := n.Announce(ctx, root)
		switch {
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

// Advertise refreshes shares for the lifetime of the supplied context.
func (n *Node) Advertise(ctx context.Context, roots []filehash.Digest, report func(error)) {
	if len(n.config.Indexes) == 0 || len(roots) == 0 {
		return
	}
	st := &advertiseState{nextName: make(map[filehash.Digest]time.Time)}
	var restore restoreSchedule
	ticker := time.NewTicker(4 * time.Hour)
	defer ticker.Stop()
	poll := time.NewTicker(30 * time.Second)
	defer poll.Stop()
	due := true
	for {
		now := time.Now()
		if due || restore.ready(now) {
			if restore.ready(now) {
				restore.done(now)
			} else {
				restore.pending = false
			}
			n.advertiseRound(ctx, roots, st, report)
			due = false
		}
		select {
		case <-ctx.Done():
			return
		case <-n.ctx.Done():
			return
		case <-ticker.C:
			due = true
		case <-n.refresh:
			restore.change(time.Now())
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
