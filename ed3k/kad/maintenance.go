package kad

import (
	"context"
	"crypto/rand"
	"errors"
	mathrand "math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"

	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	quic "mymule/ed3k/third_party/gen/quic"
	"mymule/ed3k/transport"
)

func refreshAfter(now time.Time) time.Time { return now.Add(time.Hour + mathrand.N(time.Hour)) }

func (t *Table) touched(target ID, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if i := bucketIndex(t.self, target); i < 128 {
		t.refresh[i] = refreshAfter(now)
	}
}

func (t *Table) report(c Contact, ok bool, now time.Time) { t.reportAt(c, ok, true, now) }

// reportAt counts one attempt. A success resets the failed attempts; only
// one that verifies (an answer on a connection this node dialled, or a
// check dial's Hello) restarts the contact's 60 min (§10.2 Maintenance).
func (t *Table) reportAt(c Contact, ok, verify bool, now time.Time) {
	online := false
	defer func() { t.wentOnline(online) }()
	t.mu.Lock()
	defer t.mu.Unlock()
	i := t.find(c.ID)
	if ok {
		if i >= 0 && t.entries[i].contact == c {
			e := &t.entries[i]
			e.failed = time.Time{}
			e.pending = false
			if verify {
				e.due = refreshAfter(now)
			}
		}
		online = t.activity(now)
		return
	}
	if t.offline {
		return
	}
	if len(t.failedSites) < 4 {
		t.failedSites[groups(c.Endpoint.Addr()).site] = true
	}
	if t.checkOffline(now) {
		return
	}
	if i < 0 || t.entries[i].contact != c {
		return
	}
	e := &t.entries[i]
	if e.failed.IsZero() {
		e.failed = now
		e.due = now.Add(5 * time.Minute)
		return
	}
	if now.Sub(e.failed) < 5*time.Minute {
		return
	}
	if !t.lastReply.After(e.failed) {
		t.held = true
		e.pending = true
		e.due = now.Add(5 * time.Minute)
		return
	}
	t.drop(i, now)
}

// maxDropped is how many contacts dropped for failed attempts a table
// remembers for a rejoin (bootstrap.md §4.1, 200).
const maxDropped = 200

// drop removes a contact for failed attempts and remembers it, newest
// first, as a rejoin candidate (bootstrap.md §4.1, review K11).
func (t *Table) drop(i int, now time.Time) {
	c := t.entries[i].contact
	t.remove(i, now)
	t.dropped = slices.DeleteFunc(t.dropped, func(old Contact) bool { return old == c })
	t.dropped = slices.Insert(t.dropped, 0, c)
	t.dropped = t.dropped[:min(len(t.dropped), maxDropped)]
}

// Dropped returns the contacts dropped for failed attempts, newest first.
func (t *Table) Dropped() []Contact {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.dropped)
}

func (t *Table) dueWork(now time.Time) ([]Contact, []ID) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.checkOffline(now)
	var contacts []Contact
	var targets []ID
	deepest := -1
	for i := range t.entries {
		e := &t.entries[i]
		if !now.Before(e.due) && len(contacts) < 3 {
			contacts = append(contacts, e.contact)
			e.due = now.Add(5 * time.Minute)
		}
		deepest = max(deepest, e.bucket)
	}
	// Every bucket gets its refresh, empty ones included (review K8), down
	// to one past the deepest occupied bucket: a lookup there covers the own
	// neighbourhood, the deeper buckets hold nobody to find.
	if deepest >= 0 {
		for b := range min(deepest+2, 128) {
			if t.refresh[b].IsZero() {
				t.refresh[b] = refreshAfter(now)
			}
			if !now.Before(t.refresh[b]) && len(targets) < 1 {
				targets = append(targets, randomInBucket(t.self, b))
				t.refresh[b] = refreshAfter(now)
			}
		}
	}
	return contacts, targets
}

// randomInBucket returns a random ID sharing exactly b leading bits with self.
func randomInBucket(self ID, b int) ID {
	target := self
	j := b / 8
	random := make([]byte, len(target)-j)
	rand.Read(random)
	bit := byte(128 >> (b % 8))
	target[j] ^= bit | (random[0] & (bit - 1))
	copy(target[j+1:], random[1:])
	return target
}

// Resumed tells the table the host resumed from sleep, seen by the caller
// as a timer firing more than 2 min late (§10.2 Own network down): the 2 min
// silence restarts, the failed sites counted before are void, and every
// bucket and contact gets its maintenance within 5 min. It does not end
// offline; only a connection or datagram does. Kad infers no sleep itself
// (review K25): a slow sweep is no sleep.
func (t *Table) Resumed(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastReply = now
	clear(t.failedSites)
	t.reschedule(now)
}

// Resumed is Table.Resumed for both families.
func (n *Node) Resumed(now time.Time) {
	n.v4.Resumed(now)
	n.v6.Resumed(now)
}

// redo makes the refresh of target's bucket due again at the next sweep.
func (t *Table) redo(target ID, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if i := bucketIndex(t.self, target); i < 128 {
		t.refresh[i] = now
	}
}

// refreshLookups bounds the bucket refresh lookups running at once.
const refreshLookups = 4

// Maintain performs a bounded batch of due checks, and starts the due
// bucket refreshes in background (review K25): a refresh lookup takes up to
// 60 s, and the sweep must keep its pace while the network is down. A
// refresh finding no free slot runs at a later sweep.
func (n *Node) Maintain(ctx context.Context, v6 bool, connect Connect) {
	table := n.Table(v6)
	contacts, targets := table.dueWork(time.Now())
	for _, target := range targets {
		select {
		case n.refresh <- struct{}{}:
			go func() {
				defer func() { <-n.refresh }()
				n.Lookup(ctx, &wire.KadRequest{Target: target[:]}, v6, nil, connect)
			}()
		default:
			table.redo(target, time.Now())
		}
	}
	for _, c := range contacts {
		if ctx.Err() != nil {
			return
		}
		want := uint32(1)
		if v6 {
			want = 2
		}
		// The check is reconnected outbound, beside an inbound connection
		// of the contact if one lives (§10.2 Maintenance, review K19).
		_, _, _, _, _ = n.ask(transport.WithCheckDial(ctx), &wire.KadRequest{Target: n.config.ID[:], Want: want}, c, connect, true)
	}
}

// busyClose reports a connection the peer refused or closed with BUSY.
func busyClose(err error) bool {
	var closed *quic.ApplicationError
	return errors.As(err, &closed) && closed.Remote && transport.ReadCloseCode(closed.ErrorCode) == transport.CodeBusy
}

// outcome counts a request's result for the contact (§10.2). An Error answer
// neither counts nor resets; nor does a dial the local transport refused:
// because the peer is already connected in that family (the contact is
// alive, the inbound connection just cannot be used from here), or because
// of its own back-off after a BUSY close (review K28), which says nothing
// of the contact now; nor an answer this node gave up for its own frame
// memory (protocol.ErrBodyBudget, review W5).
//
// dialled tells an answer on a connection this node opened, which verifies
// the contact, from one on the contact's inbound connection, which only
// resets its failed attempts (§10.2).
func (t *Table) outcome(ctx context.Context, c Contact, answer *wire.KadAnswer, err error, dialled bool) {
	var remote *protocol.RemoteError
	if ctx.Err() == nil && !errors.As(err, &remote) && !errors.Is(err, transport.ErrPeerConnected) && !errors.Is(err, transport.ErrPeerBusy) &&
		!errors.Is(err, protocol.ErrBodyBudget) {
		t.reportAt(c, answer != nil, dialled, time.Now())
	}
}

// Activity records network liveness, never routing eligibility.
func (t *Table) Activity(source netip.AddrPort, now time.Time) {
	if source.Addr().Is6() != t.ipv6 || !endpoint.Allowed(source, t.named) {
		return
	}
	online := false
	defer func() { t.wentOnline(online) }()
	t.mu.Lock()
	defer t.mu.Unlock()
	online = t.activity(now)
}

// wentOnline calls OnOnline, outside t.mu, when offline ended.
func (t *Table) wentOnline(online bool) {
	if online && t.OnOnline != nil {
		t.OnOnline()
	}
}

// activity records liveness; it reports whether offline ended (§10.2).
func (t *Table) activity(now time.Time) (online bool) {
	if now.Before(t.lastReply) {
		return false
	}
	t.checkOffline(now)
	t.lastReply = now
	clear(t.failedSites)
	if t.offline {
		t.offline = false
		online = true
		t.reschedule(now)
	}
	if t.held {
		for i := len(t.entries) - 1; i >= 0; i-- {
			if t.entries[i].pending {
				t.drop(i, now)
			}
		}
		t.held = false
	}
	return online
}

func (t *Table) checkOffline(now time.Time) bool {
	if !t.offline && len(t.failedSites) >= 4 && now.Sub(t.lastReply) >= 2*time.Minute {
		t.offline = true
		t.held = false
		for i := range t.entries {
			e := &t.entries[i]
			if !e.failed.Before(t.lastReply) {
				e.failed = time.Time{}
				e.pending = false
			}
		}
	}
	return t.offline
}

func (t *Table) reschedule(now time.Time) {
	for i := range t.entries {
		t.entries[i].due = now.Add(mathrand.N(5 * time.Minute))
	}
	for i := range t.refresh {
		t.refresh[i] = now.Add(mathrand.N(5 * time.Minute))
	}
}

// dialInChecks bounds the one-off outbound checks of contacts known only
// from their inbound connection: one per node ID per hour, at most
// maxDialInChecks remembered.
type dialInChecks struct {
	mu sync.Mutex
	at map[ID]time.Time
}

const (
	maxDialInChecks  = 1024
	dialInCheckAgain = time.Hour
)

// verifyDialledIn opens the outbound check of §10.2 Contacts that dialled
// in beside the contact's inbound connection (transport.WithCheckDial); a
// Hello there saying ROUTER and nat = 1 inserts it (ObserveOutbound). The
// check runs in background and is never closed on this node's account.
func (n *Node) verifyDialledIn(ctx context.Context, c Contact, connect Connect) {
	x := &n.dialIn
	now := time.Now()
	x.mu.Lock()
	if x.at == nil {
		x.at = make(map[ID]time.Time)
	}
	if last, found := x.at[c.ID]; found && now.Sub(last) < dialInCheckAgain {
		x.mu.Unlock()
		return
	}
	if len(x.at) >= maxDialInChecks {
		for id, last := range x.at {
			if now.Sub(last) >= dialInCheckAgain {
				delete(x.at, id)
			}
		}
	}
	if len(x.at) >= maxDialInChecks {
		x.mu.Unlock()
		return
	}
	x.at[c.ID] = now
	x.mu.Unlock()
	go func() {
		check, cancel := context.WithTimeout(transport.WithCheckDial(context.WithoutCancel(ctx)), 10*time.Second)
		defer cancel()
		session, release, err := connect(check, c)
		if release != nil {
			defer release()
		}
		if err == nil && session != nil && session.Initiated() && session.PeerNodeID() == c.ID {
			n.Table(c.Endpoint.Addr().Is6()).ObserveOutbound(session, time.Now())
		}
	}()
}
