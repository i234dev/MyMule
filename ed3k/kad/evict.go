package kad

import (
	"bytes"
	"math/big"
	"slices"
	"time"
)

// Out-of-zone eviction, local policy of docs/store-eviction.md §9: a full
// node that gets a Store first drops records whose target lies far outside
// its zone in every family it has a routing ID in. It ignores searches for
// them anyway (§10.3), so a peer sees no difference. Never at an index node,
// responsible for every target. And the node must not be responsible for the
// target (§10.8): with few contacts in the target's bucket it still answers
// responsible, however far the target. Records of evictable kinds only.
const (
	evictFarFactor   = 16               // far = above 16 × the zone radius
	evictCountAfter  = time.Hour        // contacts count for the radius after this long in the table
	evictPerStore    = 256              // records evicted per Store at most
	evictScanPause   = 60 * time.Second // after a scan that found fewer
	zoneContactCount = bucketSize       // the radius is the distance to the K-th closest contact
)

// zone returns the own routing ID of the family, its radius, the XOR
// distance to the K-th closest contact that has been in the table 1 h, and
// the routing IDs of those contacts. ok is false without an adopted routing
// ID or with fewer such contacts.
func (t *Table) zone(now time.Time) (own, radius ID, contacts []ID, adopted, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.adopted {
		return ID{}, ID{}, nil, false, false
	}
	var distances []ID
	for _, e := range t.entries {
		if now.Sub(e.added) < evictCountAfter {
			continue
		}
		position := RoutingID(e.contact.ID, e.contact.Endpoint.Addr(), t.named)
		contacts = append(contacts, position)
		distances = append(distances, xor(position, t.self))
	}
	if len(distances) < zoneContactCount {
		return t.self, ID{}, nil, true, false
	}
	slices.SortFunc(distances, func(a, b ID) int { return bytes.Compare(a[:], b[:]) })
	return t.self, distances[zoneContactCount-1], contacts, true, true
}

func xor(a, b ID) (d ID) {
	for i := range d {
		d[i] = a[i] ^ b[i]
	}
	return d
}

// farFunc computes the zone of each family once and returns, for one scan,
// whether a target lies above 16 × the zone radius from every own routing
// ID with K counted contacts closer to it there (not responsible, §10.3),
// and its smallest distance to one (review K26: no zone per target). A
// family with an own routing ID but an unknown zone makes nothing far.
func (n *Node) farFunc(now time.Time) func(ID) (ID, bool) {
	type zone struct {
		own      ID
		limit    *big.Int
		contacts []ID
	}
	var zones []zone
	for _, table := range []*Table{n.v4, n.v6} {
		own, radius, contacts, adopted, ok := table.zone(now)
		if !adopted {
			continue
		}
		if !ok {
			return func(ID) (ID, bool) { return ID{}, false }
		}
		zones = append(zones, zone{own, new(big.Int).Mul(new(big.Int).SetBytes(radius[:]), big.NewInt(evictFarFactor)), contacts})
	}
	distance := new(big.Int)
	return func(target ID) (ID, bool) {
		var nearest ID
		for i, z := range zones {
			d := xor(z.own, target)
			if distance.SetBytes(d[:]).Cmp(z.limit) <= 0 {
				return ID{}, false
			}
			nearer := 0
			for _, c := range z.contacts {
				if closer(c, z.own, target) {
					if nearer++; nearer == bucketSize {
						break
					}
				}
			}
			if nearer < bucketSize {
				return ID{}, false // still responsible there
			}
			if i == 0 || bytes.Compare(d[:], nearest[:]) < 0 {
				nearest = d
			}
		}
		return nearest, len(zones) > 0
	}
}

// evictFar drops up to 256 records of far targets, furthest first, and
// returns how many. A scan finding fewer pauses scans for 60 s. Evicted
// records leave no quota hold: their publishers caused nothing. Called with
// s.mu held.
func (s *recordStore) evictFar(now time.Time) int {
	if s.far == nil || now.Before(s.evictPause) {
		return 0
	}
	far := s.far(now)
	type victim struct {
		target   recordTarget
		key      recordKey
		distance ID
	}
	var victims []victim
	for target, set := range s.sets {
		if !evictable(target.kind) {
			continue
		}
		d, ok := far(target.target)
		if !ok {
			continue
		}
		for key := range set {
			victims = append(victims, victim{target, key, d})
		}
	}
	slices.SortFunc(victims, func(a, b victim) int { return bytes.Compare(b.distance[:], a.distance[:]) })
	victims = victims[:min(len(victims), evictPerStore)]
	if len(victims) < evictPerStore {
		s.evictPause = now.Add(evictScanPause)
	}
	for _, v := range victims {
		record := s.remove(v.target, v.key)
		if placed(v.target.kind) {
			s.dropHold(v.target, quotaKey{pub: record.pub, root: record.root})
			shared := false // the site's hold stands for another kept record too
			for pub := range s.roots[v.target][record.root] {
				shared = shared || s.sets[v.target][recordKey{pub: pub, root: record.root}].site == record.site
			}
			if !shared {
				s.dropHold(v.target, quotaKey{site: record.site, root: record.root})
			}
		}
	}
	return len(victims)
}
