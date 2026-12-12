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
	lastSweep   time.Time
	refresh     [128]time.Time
	retired     map[netip.Prefix]retiredHost
}

// NewTable creates a routing table for one family, initially based on the node ID.
func NewTable(id ID, ipv6, named bool) *Table {
	return &Table{lastReply: time.Now(), failedSites: make(map[netip.Prefix]bool), id: id, self: id, ipv6: ipv6, named: named, retired: make(map[netip.Prefix]retiredHost)}
}

// SetAddress re-buckets contacts after adopting an address in this family.
func (t *Table) SetAddress(ep netip.AddrPort) bool {
	if !endpoint.Allowed(ep, t.named) || ep.Addr().Is6() != t.ipv6 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	next := RoutingID(t.id, ep.Addr(), t.named)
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

// ObserveOutbound optionally inserts the authenticated remote endpoint from a
// successful outbound dial, or removes a peer that has stopped routing.
func (t *Table) ObserveOutbound(session *protocol.Session, dialedIn bool, now time.Time) bool {
	if !session.Initiated() {
		return false
	}
	ep, err := endpoint.UDP(session.RemoteAddr())
	if err != nil || ep.Addr().Is6() != t.ipv6 {
		return false
	}
	id := session.PeerNodeID()
	hello := session.PeerHello()
	t.mu.Lock()
	defer t.mu.Unlock()
	i := t.find(id)
	if hello.Caps&1 == 0 || hello.Nat != 1 {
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
	if !t.exempt(ep) {
		if retired, found := t.retired[groups(ep.Addr()).host]; found && retired.id != id {
			return false
		}
	}
	entry := tableEntry{due: refreshAfter(now), contact: Contact{id, ep}, dialedIn: dialedIn}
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

func (t *Table) exempt(ep netip.AddrPort) bool {
	return t.named && endpoint.Private(ep.Addr())
}

func (t *Table) insert(entry tableEntry) bool {
	entry.bucket = bucketIndex(t.self, RoutingID(entry.contact.ID, entry.contact.Endpoint.Addr(), t.named))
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
	t.entries = append(t.entries, entry)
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
