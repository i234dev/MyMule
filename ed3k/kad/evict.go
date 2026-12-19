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
// responsible for every target.
const (
	evictFarFactor   = 16               // far = above 16 × the zone radius
	evictCountAfter  = time.Hour        // contacts count for the radius after this long in the table
	evictPerStore    = 256              // records evicted per Store at most
	evictScanPause   = 60 * time.Second // after a scan that found fewer
	zoneContactCount = bucketSize       // the radius is the distance to the K-th closest contact
)

// zone returns the own routing ID of the family and its radius: the XOR
// distance to the K-th closest contact that has been in the table 1 h. ok is
// false without an adopted routing ID or with fewer such contacts.
func (t *Table) zone(now time.Time) (own, radius ID, adopted, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.adopted {
		return ID{}, ID{}, false, false
	}
	var distances []ID
	for _, e := range t.entries {
		if now.Sub(e.added) < evictCountAfter {
			continue
		}
		position := RoutingID(e.contact.ID, e.contact.Endpoint.Addr(), t.named)
		var d ID
		for i := range d {
			d[i] = position[i] ^ t.self[i]
		}
		distances = append(distances, d)
	}
	if len(distances) < zoneContactCount {
		return t.self, ID{}, true, false
	}
	slices.SortFunc(distances, func(a, b ID) int { return bytes.Compare(a[:], b[:]) })
	return t.self, distances[zoneContactCount-1], true, true
}

// farFunc computes the zone of each family once and returns, for one scan,
// whether a target lies above 16 × the zone radius from every own routing
// ID, and its smallest distance to one (review K26: no zone per target). A
// family with an own routing ID but an unknown zone makes nothing far.
func (n *Node) farFunc(now time.Time) func(ID) (ID, bool) {
	type zone struct {
		own   ID
		limit *big.Int
	}
	var zones []zone
	for _, table := range []*Table{n.v4, n.v6} {
		own, radius, adopted, ok := table.zone(now)
		if !adopted {
			continue
		}
		if !ok {
			return func(ID) (ID, bool) { return ID{}, false }
		}
		zones = append(zones, zone{own, new(big.Int).Mul(new(big.Int).SetBytes(radius[:]), big.NewInt(evictFarFactor))})
	}
	distance := new(big.Int)
	return func(target ID) (ID, bool) {
		var nearest ID
		for i, z := range zones {
			var d ID
			for j := range d {
				d[j] = z.own[j] ^ target[j]
			}
			if distance.SetBytes(d[:]).Cmp(z.limit) <= 0 {
				return ID{}, false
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
		if record.file != nil {
			s.dropHold(v.target, quotaKey{pub: record.pub, root: record.root})
			s.dropHold(v.target, quotaKey{site: record.site, root: record.root})
		}
	}
	return len(victims)
}
