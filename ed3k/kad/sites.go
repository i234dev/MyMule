package kad

import (
	"bytes"
	"container/heap"
	"net/netip"
	"time"

	wire "mymule/ed3k/proto"
)

// maxSites is where an entry's site count saturates (§10.8).
const maxSites = 255

// maxRefused is how many refused zones a CLAIM target remembers (name.md §4.2).
const maxRefused = 64

// A siteSet is the publisher sites counted for an entry, each until the
// record it stored would have expired, also after displacement (§10.8
// sites; file-set.md §6, alias.md §3, name.md §4.2).
type siteSet map[netip.Prefix]time.Time

func (m siteSet) count(now time.Time) int {
	n := 0
	for _, until := range m {
		if now.Before(until) {
			n++
		}
	}
	return n
}

// A refusedZone is a CLAIM zone answered FULL, with its sites (name.md §4.2).
type refusedZone struct {
	at    time.Time // remembered since
	sites siteSet
}

type siteEnd struct {
	until  time.Time
	target recordTarget
	root   [32]byte
}

type siteHeap []siteEnd

func (h siteHeap) Len() int           { return len(h) }
func (h siteHeap) Less(i, j int) bool { return h[i].until.Before(h[j].until) }
func (h siteHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *siteHeap) Push(x any)        { *h = append(*h, x.(siteEnd)) }
func (h *siteHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// countSite adds the site of a record answered STORED to its entry.
func (s *recordStore) countSite(target recordTarget, root [32]byte, r storedRecord, now time.Time) {
	if !sited(target.kind) {
		return
	}
	entries := s.sites[target]
	if entries == nil {
		entries = make(map[[32]byte]siteSet)
		s.sites[target] = entries
	}
	if entries[root] == nil {
		entries[root] = make(siteSet)
	}
	s.addSite(target, root, entries[root], r.site, r.expires)
	if len(entries[root]) == 0 {
		delete(entries, root)
	}
	if len(entries) == 0 {
		delete(s.sites, target)
	}
}

// addSite remembers a site in a set; the sites of the whole store are
// bounded, beyond which a new one goes uncounted.
func (s *recordStore) addSite(target recordTarget, root [32]byte, set siteSet, site netip.Prefix, until time.Time) {
	end, found := set[site]
	if found && !until.After(end) {
		return
	}
	if !found {
		if len(set) >= maxSites || s.siteCount >= sitesPerRecord*s.capacity {
			return
		}
		s.siteCount++
	}
	set[site] = until
	heap.Push(&s.siteLapse, siteEnd{until, target, root})
}

// pruneSites forgets the sites whose record would have expired.
func (s *recordStore) pruneSites(now time.Time) {
	for len(s.siteLapse) > 0 && !now.Before(s.siteLapse[0].until) {
		e := heap.Pop(&s.siteLapse).(siteEnd)
		if set := s.sites[e.target][e.root]; set != nil {
			if s.dropEnded(set, now); len(set) == 0 {
				s.dropSites(e.target, e.root)
			}
		}
		if zone := s.refused[e.target][e.root]; zone != nil {
			if s.dropEnded(zone.sites, now); len(zone.sites) == 0 {
				s.dropRefused(e.target, e.root)
			}
		}
	}
	// Renewals push a site again; rebuild once stale entries dominate.
	if len(s.siteLapse) > 2*s.siteCount+1024 {
		s.siteLapse = s.siteLapse[:0]
		add := func(target recordTarget, root [32]byte, set siteSet) {
			for _, until := range set {
				s.siteLapse = append(s.siteLapse, siteEnd{until, target, root})
			}
		}
		for target, entries := range s.sites {
			for root, set := range entries {
				add(target, root, set)
			}
		}
		for target, zones := range s.refused {
			for root, zone := range zones {
				add(target, root, zone.sites)
			}
		}
		heap.Init(&s.siteLapse)
	}
}

func (s *recordStore) dropEnded(set siteSet, now time.Time) {
	for site, until := range set {
		if !now.Before(until) {
			delete(set, site)
			s.siteCount--
		}
	}
}

// dropSites forgets an entry's sites.
func (s *recordStore) dropSites(target recordTarget, root [32]byte) {
	s.siteCount -= len(s.sites[target][root])
	delete(s.sites[target], root)
	if len(s.sites[target]) == 0 {
		delete(s.sites, target)
	}
}

func (s *recordStore) dropRefused(target recordTarget, root [32]byte) {
	if zone := s.refused[target][root]; zone != nil {
		s.siteCount -= len(zone.sites)
		delete(s.refused[target], root)
		if len(s.refused[target]) == 0 {
			delete(s.refused, target)
		}
	}
}

// claimZone judges a record for a zone not held at a CLAIM target holding
// its 64 zones (name.md §4.2). The weakest held zone, by fewest sites, then
// the earliest first store of a record still held, then the lower zone, gives
// way when it has at most 1 site or the new zone's sites, those of earlier
// refusals included, outnumber its own: then the new zone keeps its count,
// the old one is remembered as refused, and STORED tells place to go on.
// Else the zone is remembered with this site and the record is FULL. A Store
// with signer neither replaces a zone nor is remembered. A record the store
// has no room for, judged without the weakest zone, changes no zone (review
// K50).
func (s *recordStore) claimZone(target recordTarget, key recordKey, record storedRecord, charges int, now time.Time) wire.StoreResult {
	type held struct {
		zone  [32]byte
		sites int
		first int64
	}
	var weakest *held
	for zone, pubs := range s.roots[target] {
		h := held{zone: zone, sites: len(s.sites[target][zone])}
		for pub := range pubs {
			if first := s.sets[target][recordKey{pub: pub, root: zone}].x().first.Unix(); h.first == 0 || first < h.first {
				h.first = first
			}
		}
		if weakest == nil || h.sites < weakest.sites || h.sites == weakest.sites &&
			(h.first < weakest.first || h.first == weakest.first && bytes.Compare(h.zone[:], weakest.zone[:]) < 0) {
			weakest = &h
		}
	}
	// The zone's sites: of its refusals, of records it held before, and
	// this one's.
	refused := s.refused[target][key.root]
	named := make(map[netip.Prefix]bool)
	for site := range s.sites[target][key.root] {
		named[site] = true
	}
	if refused != nil {
		for site := range refused.sites {
			named[site] = true
		}
	}
	if !record.forwarded {
		named[record.site] = true
	}
	sites := len(named)
	yields := weakest.sites <= 1 || sites > weakest.sites
	switch {
	case record.forwarded && yields:
		return wire.StoreResult_REJECTED
	case record.forwarded:
		return s.full(target, now)
	case s.ledgerCount+charges > holdsPerRecord*s.capacity:
		return wire.StoreResult_BUSY
	case !yields:
		if refused == nil {
			refused = s.rememberRefused(target, key.root, make(siteSet), now)
		}
		s.addSite(target, key.root, refused.sites, record.site, record.expires)
		if len(refused.sites) == 0 {
			s.dropRefused(target, key.root)
			return s.full(target, now)
		}
		// Refused zones count toward the per-key and per-site limits as held
		// ones do, until the record would have expired.
		s.charge(target, quotaKey{pub: key.pub, root: key.root}, record.expires, record.groups())
		s.charge(target, quotaKey{site: record.site, root: key.root}, record.expires, record.groups())
		return s.full(target, now)
	}
	gone := make(map[recordKey]storedRecord)
	for pub := range s.roots[target][weakest.zone] {
		k := recordKey{pub: pub, root: weakest.zone}
		gone[k] = s.remove(target, k)
	}
	if result := s.room(target, key, record, now); result != wire.StoreResult_STORED {
		for k, r := range gone {
			s.add(target, k, r)
		}
		return result
	}
	// The new zone leaves the refused ones before the old one joins them.
	s.adoptRefused(target, key.root)
	displaced := s.sites[target][weakest.zone]
	delete(s.sites[target], weakest.zone)
	if len(s.sites[target]) == 0 {
		delete(s.sites, target)
	}
	if len(displaced) != 0 {
		s.rememberRefused(target, weakest.zone, displaced, now)
	}
	return wire.StoreResult_STORED
}

// adoptRefused gives a zone that takes a place the sites of its refusals, by
// whatever way it got in: a zone is held or refused, never both, or its
// sites and quota holds would be counted, and dropped, twice (internal
// review 7, M1).
func (s *recordStore) adoptRefused(target recordTarget, root [32]byte) {
	zone := s.refused[target][root]
	if zone == nil {
		return
	}
	delete(s.refused[target], root)
	if len(s.refused[target]) == 0 {
		delete(s.refused, target)
	}
	if s.sites[target] == nil {
		s.sites[target] = make(map[[32]byte]siteSet)
	}
	if held := s.sites[target][root]; held != nil {
		s.mergeSites(held, zone.sites)
	} else {
		s.sites[target][root] = zone.sites
	}
}

// mergeSites moves the sites of from, counted already, into set; of a site in
// both the later end stays.
func (s *recordStore) mergeSites(set, from siteSet) {
	for site, until := range from {
		end, found := set[site]
		if found || len(set) >= maxSites {
			s.siteCount--
		}
		if found && until.After(end) || !found && len(set) < maxSites {
			set[site] = until
		}
	}
}

// rememberRefused adds a refused zone, whose sites are counted already. Over
// 64 the one with fewest sites goes, of those the earliest remembered, and
// with it what it counted toward the quotas.
func (s *recordStore) rememberRefused(target recordTarget, zone [32]byte, sites siteSet, now time.Time) *refusedZone {
	zones := s.refused[target]
	if z := zones[zone]; z != nil {
		s.mergeSites(z.sites, sites)
		return z
	}
	if zones == nil {
		zones = make(map[[32]byte]*refusedZone)
		s.refused[target] = zones
	}
	if len(zones) >= maxRefused {
		var forget [32]byte
		var least *refusedZone
		for root, z := range zones {
			if least == nil || len(z.sites) < len(least.sites) || len(z.sites) == len(least.sites) &&
				(z.at.Before(least.at) || z.at.Equal(least.at) && bytes.Compare(root[:], forget[:]) < 0) {
				forget, least = root, z
			}
		}
		s.siteCount -= len(least.sites)
		delete(zones, forget)
		var holds []quotaKey
		for k := range s.ledgers[target] {
			if k.root == forget && s.roots[target][forget] == nil {
				holds = append(holds, k)
			}
		}
		for _, k := range holds {
			s.dropHold(target, k)
		}
	}
	z := &refusedZone{at: now, sites: sites}
	zones[zone] = z
	return z
}
