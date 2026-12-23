package kad

import (
	"net/netip"
	"slices"
	"sync"
	"time"

	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/protocol"
)

const bucketSize = 10

type tableEntry struct {
	contact     Contact
	bucket      int
	dialedIn    bool
	due, failed time.Time
	added       time.Time // inserted; counts for the zone radius after 1 h
	pending     bool
}

type retiredHost struct {
	id    ID
	until time.Time
}

// Table represents one address family's verified routing table.
type Table struct {
	mu          sync.Mutex
	id          ID
	self        ID
	ipv6, named bool
	entries     []tableEntry // Insertion order also defines re-bucketing priority.
	lastReply   time.Time
	failedSites map[netip.Prefix]bool
	offline     bool
	held        bool
	refresh     [128]time.Time
	retired     map[netip.Prefix]retiredHost
	adopted     bool
	learned     map[ID]learnedContact
	dialedIn    map[ID]time.Time  // first learned from a connection it opened (§10.2)
	dialIns     []dialInCandidate // dialled in while the table is thin, oldest first (§10.2)
	dropped     []Contact         // dropped for failed attempts, newest first
	// OnOnline, if set, is called (outside the table's lock) when the
	// family leaves offline (§10.2 Own network down). Set it before use.
	OnOnline func()
}

// learnedContact remembers that a node ID was first learned otherwise than
// from a connection it opened: from an answer or a seed list.
type learnedContact struct {
	at time.Time
}

const (
	maxLearned  = 8192
	learnedLife = 6 * time.Hour
	// Dialled-in marks are kept without a time limit, apart from answers'
	// sightings (review K2): only completed inbound handshakes add one, so
	// only another dial-in can push the oldest out once this many are held.
	maxDialedIn = 1 << 16
)

// dialInCandidate is a ROUTER that dialled in, waiting for the outbound
// check that may insert it. contact holds the observed address of its
// authenticated connection, never one it claims.
type dialInCandidate struct {
	contact Contact
	session *protocol.Session
	at      time.Time
}

const (
	// thinTable: with fewer contacts than this a table checks the ROUTERs
	// that dial in by itself. Own lookups cannot start from an empty table
	// and find little from a thin one, so an open node would stay unknown
	// to Kad although ROUTERs reach it (review K47). Above it, a dialled-in
	// ROUTER is checked only once an own lookup names it.
	thinTable = bucketSize
	// maxDialIns bounds the waiting candidates; dialInLife is how long one
	// waits for its turn, dialInBusy how long for the open exchanges of
	// its connection (§10.2: at most 60 s, then left out).
	maxDialIns = 64
	dialInLife = 5 * time.Minute
	dialInBusy = time.Minute
)

// NewTable creates a routing table for one family, initially based on the node ID.
func NewTable(id ID, ipv6, named bool) *Table {
	return &Table{lastReply: time.Now(), failedSites: make(map[netip.Prefix]bool), id: id, self: id, ipv6: ipv6, named: named, retired: make(map[netip.Prefix]retiredHost), learned: make(map[ID]learnedContact), dialedIn: make(map[ID]time.Time)}
}

// SetAddress re-buckets contacts after adopting an address in this family.
func (t *Table) SetAddress(ep netip.AddrPort) bool {
	if !endpoint.Allowed(ep, t.named) || ep.Addr().Is6() != t.ipv6 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	next := RoutingID(t.id, ep.Addr(), t.named)
	t.adopted = true
	if next == t.self {
		return true
	}
	if t.self != t.id {
		t.reschedule(time.Now())
	}
	t.self = next
	previous := t.entries
	t.entries = nil
	for _, entry := range previous {
		t.insert(entry)
	}
	return true
}

// Own returns the routing ID of the address adopted in this family.
func (t *Table) Own() (ID, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.self, t.adopted
}

// learn records how a node ID was first learned. Later sightings do not
// change it: a contact first named by an answer stays not dialled-in, and a
// dialled-in mark is never undone by a later answer (review K2).
func (t *Table) learn(id ID, dialedIn bool, now time.Time) {
	if _, marked := t.dialedIn[id]; marked {
		return
	}
	if old, found := t.learned[id]; found && now.Sub(old.at) < learnedLife {
		return
	}
	if dialedIn {
		delete(t.learned, id)
		if len(t.dialedIn) >= maxDialedIn {
			var oldest ID
			var at time.Time
			for k, v := range t.dialedIn {
				if at.IsZero() || v.Before(at) {
					oldest, at = k, v
				}
			}
			delete(t.dialedIn, oldest)
		}
		t.dialedIn[id] = now
		return
	}
	if len(t.learned) >= maxLearned {
		var oldest ID
		var at time.Time
		for k, v := range t.learned {
			if now.Sub(v.at) >= learnedLife {
				delete(t.learned, k)
			} else if at.IsZero() || v.at.Before(at) {
				oldest, at = k, v.at
			}
		}
		if len(t.learned) >= maxLearned {
			delete(t.learned, oldest)
		}
	}
	t.learned[id] = learnedContact{now}
}

// Learned records node IDs this node learned from answers or seed lists.
func (t *Table) Learned(contacts []Contact, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range contacts {
		t.learn(c.ID, false, now)
	}
}

func routerHello(session *protocol.Session) bool {
	hello := session.PeerHello()
	return hello.Caps&1 != 0 && hello.Nat == 1
}

// ObserveInbound handles a connection the peer opened: a table contact whose
// Hello no longer says ROUTER and nat = 1 is removed (review K9); a node not
// learned before is marked dialled-in (review K2). It never inserts.
func (t *Table) ObserveInbound(session *protocol.Session, now time.Time) {
	if session.Initiated() {
		return
	}
	ep, err := endpoint.UDP(session.RemoteAddr())
	if err != nil || ep.Addr().Is6() != t.ipv6 {
		return
	}
	id := session.PeerNodeID()
	t.mu.Lock()
	defer t.mu.Unlock()
	i := t.find(id)
	if !routerHello(session) {
		if i >= 0 {
			t.remove(i, now)
		}
		return
	}
	if i < 0 {
		t.learn(id, true, now)
		t.queueDialIn(dialInCandidate{Contact{id, ep}, session, now})
	}
}

// queueDialIn keeps a dialled-in ROUTER for a check while the table is
// thin: one per node ID, and of one host, site and block no more than a
// bucket takes; t.mu held.
func (t *Table) queueDialIn(c dialInCandidate) {
	if len(t.entries) >= thinTable || c.contact.ID == t.id || !endpoint.Allowed(c.contact.Endpoint, t.named) {
		return
	}
	t.dialIns = slices.DeleteFunc(t.dialIns, func(old dialInCandidate) bool {
		return old.contact.ID == c.contact.ID || c.at.Sub(old.at) >= dialInLife
	})
	var limits diversity
	for _, old := range t.dialIns {
		if !t.exempt(old.contact.Endpoint) {
			limits.add(groups(old.contact.Endpoint.Addr()), 2, 4)
		}
	}
	if len(t.dialIns) >= maxDialIns || !t.exempt(c.contact.Endpoint) && !limits.add(groups(c.contact.Endpoint.Addr()), 2, 4) {
		return
	}
	t.dialIns = append(t.dialIns, c)
}

// takeDialIns returns up to limit dialled-in ROUTERs to check now, none
// once the table is no longer thin. One the table would not insert anyway
// (dialled-in share of its bucket, diversity, churn) is forgotten unasked;
// one whose connection carries exchanges waits for them (§10.2).
func (t *Table) takeDialIns(now time.Time, limit int) []Contact {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.entries) >= thinTable {
		t.dialIns = nil
		return nil
	}
	var out []Contact
	var wait []dialInCandidate
	for _, c := range t.dialIns {
		id, ep := c.contact.ID, c.contact.Endpoint
		_, marked := t.dialedIn[id]
		switch age := now.Sub(c.at); {
		case age >= dialInLife, t.find(id) >= 0, t.churned(c.contact, now),
			!t.fits(tableEntry{contact: c.contact, dialedIn: marked}):
		case c.session != nil && c.session.Context().Err() == nil && c.session.Busy():
			if age < dialInBusy {
				wait = append(wait, c)
			}
		case len(out) == limit:
			wait = append(wait, c)
		default:
			out = append(out, Contact{id, ep})
		}
	}
	t.dialIns = wait
	return out
}

// churned reports a contact whose host group left the table under another
// node ID within the hour (ip-diversity.md §2.1 Identity churn); t.mu held.
func (t *Table) churned(c Contact, now time.Time) bool {
	if t.exempt(c.Endpoint) {
		return false
	}
	retired, found := t.retired[groups(c.Endpoint.Addr()).host]
	return found && now.Before(retired.until) && retired.id != c.ID
}

// ObserveOutbound optionally inserts the authenticated remote endpoint from a
// successful outbound dial, or removes a peer that has stopped routing. The
// dialled-in mark comes from how the node was first learned.
func (t *Table) ObserveOutbound(session *protocol.Session, now time.Time) bool {
	if !session.Initiated() {
		return false
	}
	ep, err := endpoint.UDP(session.RemoteAddr())
	if err != nil || ep.Addr().Is6() != t.ipv6 {
		return false
	}
	id := session.PeerNodeID()
	t.mu.Lock()
	defer t.mu.Unlock()
	i := t.find(id)
	if !routerHello(session) {
		if i >= 0 {
			t.remove(i, now)
		}
		return false
	}
	if id == t.id || !endpoint.Allowed(ep, t.named) {
		return false
	}
	for host, retired := range t.retired {
		if !now.Before(retired.until) {
			delete(t.retired, host)
		}
	}
	if t.churned(Contact{id, ep}, now) {
		return false
	}
	_, dialedIn := t.dialedIn[id]
	entry := tableEntry{due: refreshAfter(now), contact: Contact{id, ep}, dialedIn: dialedIn, added: now}
	if i < 0 {
		return t.insert(entry)
	}
	old := t.entries[i]
	if old.contact.Endpoint == ep {
		return true
	}
	// A replacement leaves the diversity counts before checking the new address.
	entry.dialedIn = old.dialedIn
	t.entries = slices.Delete(t.entries, i, i+1)
	if !t.insert(entry) {
		t.entries = slices.Insert(t.entries, i, old)
		return false
	}
	t.rememberHost(old.contact, now)
	return true
}

// holds reports a table contact with this node ID.
func (t *Table) holds(id ID) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.find(id) >= 0
}

// closerCount counts verified contacts closer to target than own, up to limit.
func (t *Table) closerCount(target, own ID, limit int) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	count := 0
	for _, e := range t.entries {
		if closer(RoutingID(e.contact.ID, e.contact.Endpoint.Addr(), t.named), own, target) {
			count++
			if count == limit {
				break
			}
		}
	}
	return count
}

func (t *Table) exempt(ep netip.AddrPort) bool {
	return t.named && endpoint.Private(ep.Addr())
}

func (t *Table) bucketOf(c Contact) int {
	return bucketIndex(t.self, RoutingID(c.ID, c.Endpoint.Addr(), t.named))
}

func (t *Table) insert(entry tableEntry) bool {
	if !t.fits(entry) {
		return false
	}
	entry.bucket = t.bucketOf(entry.contact)
	t.entries = append(t.entries, entry)
	return true
}

// fits reports whether the bucket, dialled-in and diversity limits leave
// room for entry; t.mu held.
func (t *Table) fits(entry tableEntry) bool {
	entry.bucket = t.bucketOf(entry.contact)
	if entry.bucket >= 128 {
		return false
	}
	bucketCount, dialedInCount := 0, 0
	var bucket, family diversity
	for _, other := range t.entries {
		inBucket := entry.bucket == other.bucket
		if inBucket {
			bucketCount++
			if other.dialedIn {
				dialedInCount++
			}
		}
		if t.exempt(other.contact.Endpoint) {
			continue
		}
		g := groups(other.contact.Endpoint.Addr())
		family.add(g, 10, 20)
		if inBucket {
			bucket.add(g, 2, 4)
		}
	}
	if bucketCount >= bucketSize || (entry.dialedIn && dialedInCount >= bucketSize/2) {
		return false
	}
	if !t.exempt(entry.contact.Endpoint) {
		g := groups(entry.contact.Endpoint.Addr())
		if !bucket.add(g, 2, 4) || !family.add(g, 10, 20) {
			return false
		}
	}
	return true
}

func (t *Table) find(id ID) int {
	return slices.IndexFunc(t.entries, func(entry tableEntry) bool { return entry.contact.ID == id })
}

func (t *Table) remove(index int, now time.Time) {
	t.rememberHost(t.entries[index].contact, now)
	t.entries = slices.Delete(t.entries, index, index+1)
}

func (t *Table) rememberHost(c Contact, now time.Time) {
	// If there is no space to remember a host, keep the existing churn protections.
	if !t.exempt(c.Endpoint) && len(t.retired) < 8192 {
		t.retired[groups(c.Endpoint.Addr()).host] = retiredHost{c.ID, now.Add(time.Hour)}
	}
}

// Closest returns up to limit verified contacts ordered by XOR distance.
func (t *Table) Closest(target ID, limit int) []Contact {
	if limit <= 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Contact, 0, len(t.entries))
	for _, e := range t.entries {
		out = append(out, e.contact)
	}
	slices.SortStableFunc(out, func(a, b Contact) int {
		aid := RoutingID(a.ID, a.Endpoint.Addr(), t.named)
		bid := RoutingID(b.ID, b.Endpoint.Addr(), t.named)
		if closer(aid, bid, target) {
			return -1
		}
		if aid == bid {
			return 0
		}
		return 1
	})
	return out[:min(limit, len(out))]
}
