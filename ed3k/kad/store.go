package kad

import (
	"bytes"
	"container/heap"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
)

// Store-wide bounds (docs/store-eviction.md §2, §5; §10.8, §11 Limits over
// all targets). The store holds capacity records, sized from memory unless
// configured. One publisher host address, site and block may each hold
// only a share of it over all targets, quota holds of §10.8 included, so one
// address range can not fill the node for everyone (review K23, K24). At an
// index node the bound is an address limit, REJECTED (ip-diversity.md §2.4);
// at a router it is own policy, DECLINED: another router may take the record
// (§10.8). Source records, signed records and mail are counted apart, so a
// host's keyword volume never refuses its SOURCE records (review K41).
//
// A Kad router sees a fraction of all targets: 1/16, 1/8 and 1/4 of its
// store per host, site and block once the store is half full
// (docs/store-eviction.md §5). Below that one address range may take up to
// that half: in a network of few routers each holds everything, and a host
// sharing many files must not be refused while there is room (review K46).
// Half full counts the records held and the quota holds (at most 2 per
// record), whichever is fuller: holds outlive the records that charged them,
// so a host replacing its own record under fresh publisher keys fills the
// ledger, not the store (internal review 5, item 1). An index node holds
// every target, so it MUST bound them always (§11): up to indexHostRecords
// per host, as the reference index, and is sized larger from memory (1/8 of
// it, or 524,288 records where memory is not read).
const (
	minStoreRecords  = 65536
	maxStoreRecords  = 1 << 22
	memoryUnit       = 1024 // records are weighed in units of 1 KiB (storedRecord.units)
	unitsPerRecord   = 3    // the store's room in units, per record of capacity
	recordMemory     = unitsPerRecord * memoryUnit
	holdMemory       = 1024    // bytes one quota hold may take, ledger, files and heap
	holdsPerRecord   = 2       // the ledger holds at most 2 quota holds per record of capacity
	storeMemory      = 32      // a router's store takes at most 1/32 of the memory
	indexMemory      = 8       // an index node's at most 1/8
	minIndexRecords  = 1 << 19 // an index node's store where memory is not read
	indexHostRecords = 100000  // records one host may hold at an index node
	hostShare        = 16      // at a router a host address holds at most 1/16 of capacity
	siteShare        = 8       // a site at most 1/8
	blockShare       = 4       // a block (/16, /32) at most 1/4
	looseShare       = 2       // below half full any of them up to 1/2
	leastMemory      = 8       // the smallest store takes no more than 1/8 of the memory
	sitesPerRecord   = 4       // publisher sites remembered (§10.8 sites) per record of capacity
	sweepPause       = 10 * time.Second
)

// A pool is counted apart in the store-wide shares.
type pool uint8

const (
	poolSource pool = iota // SOURCE and the other connection-bound records
	poolSigned             // signed records, a placed kind's by its quota holds
	poolMail               // MAIL records
)

func poolOf(kind wire.Kind) pool {
	switch ruleOf(kind).shape {
	case shapePeer:
		return poolSource
	case shapeMail:
		return poolMail
	}
	return poolSigned
}

type usageKey struct {
	pool   pool
	prefix netip.Prefix
	// memory: the entry counts units of the records held, not records.
	memory bool
}

type heldKey struct {
	class  heldClass
	prefix netip.Prefix
}

type recordTarget struct {
	target ID
	kind   wire.Kind
}
type recordKey struct {
	pub  [32]byte
	root [32]byte
}
type storedRecord struct {
	level             uint8
	forwarded         bool
	pub               [32]byte
	root              [32]byte
	host, site, block netip.Prefix
	expires           time.Time
	stored            time.Time
	source            *wire.Peer
	name              string
	signed            *wire.Signed
	file              *wire.FileInfo
	// words, ext and codec are the file name's words and extension and the
	// normalised codec, taken once when the record is stored, so a search
	// does not split every name it passes (internal review 6, kad 1).
	words      []string
	ext, codec string
	// pages are the record's places in the paging order of §10.3, taken
	// when stored: pages[gen&1] under the secret, the other under the
	// prior one while the target still pages by it (pageSlot).
	pages [2][32]byte
	// more holds what only some kinds have; nil = none of it.
	more *extra
}

// extra is the part of a record few records need. It is never changed once
// stored: answers are built from it outside the store's lock.
type extra struct {
	order recordOrder // the kinds with an order of their own
	alias *wire.Alias // ALIAS: the claim tuple alone, for the paging order
	first time.Time   // CLAIM: when this publisher's record was first stored
	seq   uint64      // MAIL: arrival order
	// sealed is a FRIEND or MAIL record.
	sealed []byte
	// http and links came with a SOURCE record (http-source.md §2.2,
	// hoster.md §2) and live and go with it (review K45).
	http, links []*wire.HttpSource
}

var noExtra extra

func (r storedRecord) x() *extra {
	if r.more == nil {
		return &noExtra
	}
	return r.more
}

// units is the memory a record is taken to use, in KiB: the messages and
// strings it holds, and its share of the maps of its target. A signed record
// of a placed kind is held encoded and in part decoded, and a target of
// its own costs it a map of each index. Measured with near-maximum records
// one per target: ALIAS 8.5 KB, KEYWORD, MEMBER and CLAIM 7 KB (4 KB for
// KEYWORDs sharing a target), the others 1.5 to 3 KB (internal review 7, M3).
func (r storedRecord) units(kind wire.Kind) int {
	size := 1100 + len(r.name) + len(r.x().sealed)
	if r.source != nil {
		size += proto.Size(r.source)
	}
	for _, list := range [][]*wire.HttpSource{r.x().http, r.x().links} {
		for _, source := range list {
			size += proto.Size(source) + 128
		}
	}
	if r.signed != nil {
		signed := proto.Size(r.signed)
		size += signed
		switch {
		case kind == wire.Kind_KEYWORD:
			size += 900 + 2*signed
		case placed(kind):
			size += 4900 + signed
		}
	}
	return (size + memoryUnit - 1) / memoryUnit
}

func (r storedRecord) groups() addressGroups { return addressGroups{r.host, r.site, r.block} }

type recordStore struct {
	capacity int
	// index: an index node, which bounds the shares always and wider.
	index bool
	// named: private addresses are exempt from every address limit
	// (ip-diversity.md §1), as Table.exempt (review K42).
	named bool
	// host, site and block are the store-wide shares, in records; the
	// loose ones bound a router below half full.
	hostLimit, siteLimit, blockLimit int
	looseHost, looseSite, looseBlock int
	// levelSize is the level size of §10.8.
	levelSize int
	spill     map[recordTarget]time.Time
	// usage counts, per pool and per host, site and block, the records held
	// that are not KEYWORD, and the per-key quota holds (which stand for
	// keyword records, one each).
	usage map[usageKey]int
	// held counts the records of the kinds bounded over all targets per host
	// and site (ip-diversity.md §2.4), units the memory of all records.
	held  map[heldKey]int
	units int
	// crowds counts, for a target of many records of a kind bounded per host
	// and site there, those of each host and site, so a Store does not walk
	// the target (internal review 7, M4).
	crowds map[recordTarget]map[netip.Prefix]int
	// sites are the publisher sites counted per entry of MEMBER, ALIAS and
	// CLAIM, refused the CLAIM zones answered FULL (sites.go).
	sites     map[recordTarget]map[[32]byte]siteSet
	refused   map[recordTarget]map[[32]byte]*refusedZone
	siteLapse siteHeap
	siteCount int
	// boxes is the mail_epoch of each MAIL target held, arrivals the last
	// arrival number given (mail.md §4).
	boxes    map[recordTarget]uint64
	arrivals uint64
	// mu is held for reading by searches, so they run side by side and a
	// waiting Store gets in after those already running (internal review
	// 6, kad 1).
	mu     sync.RWMutex
	sets   map[recordTarget]map[recordKey]storedRecord
	count  int
	expiry expiryHeap // an entry per record stored, by its expiry
	secret [32]byte
	rotate time.Time
	swept  time.Time
	// prior is the secret before the last rotation and gen counts the
	// rotations. While moving, the targets held at the rotation still page
	// by prior, except those in moved; pending lists those left to move,
	// moveKeys the records of the one being moved (§10.3 Paging).
	prior    [32]byte
	gen      uint64
	moving   bool
	moved    map[recordTarget]bool
	pending  []recordTarget
	moveKeys []recordKey
	moveMu   sync.Mutex
	// roots lists, per keyword target, the publisher keys holding a record
	// of each file root: the per-file places and the level size of §10.8
	// without a pass over the target (review K27).
	roots map[recordTarget]map[[32]byte]map[[32]byte]bool
	// ledgers hold the quota holds of §10.8 per publisher key and file and
	// per site and file, each until it lapses; files counts the holds per
	// key or site (quotaKey without root) under a target.
	ledgers     map[recordTarget]map[quotaKey]hold
	files       map[recordTarget]map[quotaKey]int
	lapse       holdHeap
	ledgerCount int
	// far, when set (not at an index node), returns for one scan a test of
	// a target against the node's zone for eviction (docs/store-eviction.md
	// §9; review K26: the zone is computed once per scan).
	far        func(now time.Time) func(ID) (distance ID, ok bool)
	evictPause time.Time
}

// storeCapacity is the configured capacity, else one sized from memory.
func storeCapacity(configured int, index bool) int {
	if configured > 0 {
		return configured
	}
	share, unknown := uint64(storeMemory), minStoreRecords
	if index {
		share, unknown = indexMemory, minIndexRecords
	}
	memory := systemMemory()
	if memory == 0 {
		return unknown
	}
	// Each record of capacity comes with up to two quota holds (§10.8). The
	// smallest store must not take a small machine's memory either.
	const each = recordMemory + holdsPerRecord*holdMemory
	least := max(min(memory/leastMemory/each, minStoreRecords), 4096)
	return int(min(max(memory/share/each, least), maxStoreRecords))
}

// Level sizes of §10.8: the initial 100,000 at a Kad router; at an index
// node the operator's choice (§11), by default smaller.
const (
	routerLevelSize = 100000
	indexLevelSize  = 1024
)

func (s *recordStore) init(config Config) {
	capacity := storeCapacity(config.MaxRecords, config.Index)
	s.capacity, s.index, s.named = capacity, config.Index, config.Named
	s.hostLimit, s.siteLimit, s.blockLimit = capacity/hostShare, capacity/siteShare, capacity/blockShare
	s.levelSize = routerLevelSize
	if config.Index {
		s.hostLimit = max(min(indexHostRecords, capacity/4), capacity/hostShare)
		s.siteLimit = max(min(2*s.hostLimit, capacity/2), s.hostLimit)
		s.blockLimit = max(capacity/2, s.siteLimit)
		s.levelSize = indexLevelSize
	}
	s.hostLimit, s.siteLimit, s.blockLimit = max(s.hostLimit, 1), max(s.siteLimit, 1), max(s.blockLimit, 1)
	s.looseHost, s.looseSite, s.looseBlock = max(capacity/looseShare, s.hostLimit), max(capacity/looseShare, s.siteLimit), max(capacity/looseShare, s.blockLimit)
	if config.LevelSize > 0 {
		s.levelSize = config.LevelSize
	}
	s.sets = make(map[recordTarget]map[recordKey]storedRecord)
	s.usage = make(map[usageKey]int)
	s.roots = make(map[recordTarget]map[[32]byte]map[[32]byte]bool)
	s.ledgers = make(map[recordTarget]map[quotaKey]hold)
	s.files = make(map[recordTarget]map[quotaKey]int)
	s.spill = make(map[recordTarget]time.Time)
	s.held = make(map[heldKey]int)
	s.sites = make(map[recordTarget]map[[32]byte]siteSet)
	s.refused = make(map[recordTarget]map[[32]byte]*refusedZone)
	s.boxes = make(map[recordTarget]uint64)
	s.crowds = make(map[recordTarget]map[netip.Prefix]int)
}

// maxUnits is the store's room in memory units.
func (s *recordStore) maxUnits() int { return unitsPerRecord * s.capacity }

// set returns the records of target, dropping those expired.
func (s *recordStore) set(target recordTarget, now time.Time) map[recordKey]storedRecord {
	s.expire(now)
	return s.sets[target]
}

// expire drops the records that have expired, earliest first: a Store or
// answer no longer walks its whole target for them, which held the store
// for a pass over up to levelSize × 3 records per request (internal
// review 6, kad 1).
func (s *recordStore) expire(now time.Time) {
	for len(s.expiry) > 0 && !now.Before(s.expiry[0].at) {
		e := heap.Pop(&s.expiry).(expiring)
		if r, held := s.sets[e.target][e.key]; held && !now.Before(r.expires) {
			s.remove(e.target, e.key)
		}
	}
	// Each record stored pushes an entry; rebuild once stale ones dominate.
	if len(s.expiry) > 2*s.count+1024 {
		s.expiry = s.expiry[:0]
		for target, set := range s.sets {
			for key, r := range set {
				s.expiry = append(s.expiry, expiring{r.expires, target, key})
			}
		}
		heap.Init(&s.expiry)
	}
}

type expiring struct {
	at     time.Time
	target recordTarget
	key    recordKey
}

type expiryHeap []expiring

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].at.Before(h[j].at) }
func (h expiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *expiryHeap) Push(x any)        { *h = append(*h, x.(expiring)) }
func (h *expiryHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// sweep drops expired records of every target and lapsed holds, at most
// once per sweepPause: a sender over its share cannot make each request
// walk the whole store (review K27).
func (s *recordStore) sweep(now time.Time) {
	if now.Sub(s.swept) < sweepPause && !now.Before(s.swept) {
		return
	}
	s.swept = now
	s.expire(now)
	s.pruneLedgers(now)
	s.pruneSites(now)
}

// overResult answers a record over a store-wide share (§10.8, §11).
func (s *recordStore) overResult() wire.StoreResult {
	if s.index {
		return wire.StoreResult_REJECTED
	}
	return wire.StoreResult_DECLINED
}

// adjustHeld counts a record of a kind bounded over all targets.
func (s *recordStore) adjustHeld(kind wire.Kind, g addressGroups, delta int) {
	class := ruleOf(kind).held
	if class == heldNone {
		return
	}
	for _, p := range []netip.Prefix{g.host, g.site} {
		k := heldKey{class, p}
		if s.held[k] += delta; s.held[k] <= 0 {
			delete(s.held, k)
		}
	}
}

// overHeld reports a host or site at its bound over all targets for the
// kind. A record replacing one from the same host or site adds none there.
func (s *recordStore) overHeld(kind wire.Kind, g, except addressGroups) bool {
	rule := ruleOf(kind)
	if rule.held == heldNone || s.exempt(g.host) {
		return false
	}
	return g.host != except.host && s.held[heldKey{rule.held, g.host}] >= rule.heldHost ||
		g.site != except.site && s.held[heldKey{rule.held, g.site}] >= rule.heldSite
}

func (s *recordStore) overHeldNow(kind wire.Kind, g, except addressGroups, now time.Time) bool {
	if !s.overHeld(kind, g, except) {
		return false
	}
	s.sweep(now)
	return s.overHeld(kind, g, except)
}

// overTarget reports the target holding as many records of the host or site
// as the kind allows, the record of key itself left out (ip-diversity.md §2.4).
func (s *recordStore) overTarget(target recordTarget, key recordKey, g addressGroups) bool {
	rule := ruleOf(target.kind)
	if rule.host == 0 || s.exempt(g.host) {
		return false
	}
	hosts, sites := 0, 0
	set := s.sets[target]
	if crowd := s.crowds[target]; crowd != nil {
		hosts, sites = crowd[g.host], crowd[g.site]
		if r, held := set[key]; held {
			hosts, sites = hosts-one(r.host == g.host), sites-one(r.site == g.site)
		}
	} else {
		for other, r := range set {
			if other != key {
				hosts, sites = hosts+one(r.host == g.host), sites+one(r.site == g.site)
			}
		}
	}
	return hosts >= rule.host || sites >= rule.site
}

// A target gets a crowd above crowdFrom records and loses it below half.
const crowdFrom = 64

// countCrowd keeps a target's crowd as a record comes (1) or has gone (-1).
func (s *recordStore) countCrowd(target recordTarget, r storedRecord, delta int) {
	if ruleOf(target.kind).host == 0 {
		return
	}
	crowd, set := s.crowds[target], s.sets[target]
	count := func(r storedRecord, delta int) {
		for _, p := range []netip.Prefix{r.host, r.site} {
			if crowd[p] += delta; crowd[p] <= 0 {
				delete(crowd, p)
			}
		}
	}
	switch {
	case crowd != nil && len(set) < crowdFrom/2:
		delete(s.crowds, target)
	case crowd != nil:
		count(r, delta)
	case len(set) > crowdFrom:
		crowd = make(map[netip.Prefix]int)
		s.crowds[target] = crowd
		for _, held := range set {
			count(held, 1)
		}
	}
}

func (s *recordStore) adjust(pl pool, g addressGroups, delta int) {
	for _, p := range []netip.Prefix{g.host, g.site, g.block} {
		if !p.IsValid() {
			continue
		}
		k := usageKey{pool: pl, prefix: p}
		s.usage[k] += delta
		if s.usage[k] <= 0 {
			delete(s.usage, k)
		}
	}
}

// weigh counts a record's memory, in all and per address and pool.
func (s *recordStore) weigh(kind wire.Kind, r storedRecord, sign int) {
	units := sign * r.units(kind)
	s.units += units
	for _, p := range []netip.Prefix{r.host, r.site, r.block} {
		if !p.IsValid() {
			continue
		}
		k := usageKey{poolOf(kind), p, true}
		if s.usage[k] += units; s.usage[k] <= 0 {
			delete(s.usage, k)
		}
	}
}

// overWeight reports a host, site or block over its share of the store's
// memory with the record in place of old: records differ in size, so their
// number alone would not bound what one address range takes.
func (s *recordStore) overWeight(kind wire.Kind, r, old storedRecord) bool {
	if s.exempt(r.host) {
		return false
	}
	units, had := r.units(kind), 0
	if old.host.IsValid() {
		had = old.units(kind)
	}
	host, site, block := s.shares()
	for _, l := range []struct {
		p, old netip.Prefix
		limit  int
	}{{r.host, old.host, host}, {r.site, old.site, site}, {r.block, old.block, block}} {
		if !l.p.IsValid() || l.p == l.old && units <= had {
			continue
		}
		used := s.usage[usageKey{poolOf(kind), l.p, true}]
		if l.p == l.old {
			used -= had
		}
		if used > 0 && used+units > l.limit*unitsPerRecord {
			return true
		}
	}
	return false
}

// exempt reports a private address of a named network: exempt from every
// address limit (ip-diversity.md §1), as Table.exempt (review K42).
func (s *recordStore) exempt(host netip.Prefix) bool {
	return s.named && host.IsValid() && endpoint.Private(host.Addr())
}

// origin returns the groups a Store's address counts in. A private address
// of a named network, exempt from the limits, is still told apart by site
// (keep rank, per-site files of §10.8): as its own host, site and block,
// IPv4 /32 or IPv6 /128 (ip-diversity.md §1).
func (s *recordStore) origin(ip netip.Addr) addressGroups {
	if s.named && endpoint.Private(ip) {
		own := netip.PrefixFrom(ip, ip.BitLen())
		return addressGroups{own, own, own}
	}
	return groups(ip)
}

// overShare reports a host, site or block at its share of a pool. A level
// where except holds the same prefix is not checked: the record or hold
// moves within it.
func (s *recordStore) overShare(pl pool, g addressGroups, except addressGroups) bool {
	if s.exempt(g.host) {
		return false
	}
	host, site, block := s.shares()
	limits := []struct {
		p, except netip.Prefix
		limit     int
	}{{g.host, except.host, host}, {g.site, except.site, site}, {g.block, except.block, block}}
	for _, l := range limits {
		if l.p.IsValid() && l.p != l.except && s.usage[usageKey{pool: pl, prefix: l.p}] >= l.limit {
			return true
		}
	}
	return false
}

// shares returns the store-wide shares in force: at an index node always the
// index ones; at a router 1/16, 1/8 and 1/4 once the store is half full
// (docs/store-eviction.md §5) by records, memory or quota holds, and the loose
// ones below that.
func (s *recordStore) shares() (host, site, block int) {
	if s.index || 2*s.count >= s.capacity || 2*s.units >= s.maxUnits() || s.ledgerCount >= holdsPerRecord*s.capacity/2 {
		return s.hostLimit, s.siteLimit, s.blockLimit
	}
	return s.looseHost, s.looseSite, s.looseBlock
}

// overShareNow is overShare after dropping what has expired, so a sender
// is not refused for records that already lapsed (sweep at most once per
// sweepPause).
func (s *recordStore) overShareNow(pl pool, g, except addressGroups, now time.Time) bool {
	if !s.overShare(pl, g, except) {
		return false
	}
	s.sweep(now)
	return s.overShare(pl, g, except)
}

// add stores a record under a key not held.
func (s *recordStore) add(target recordTarget, key recordKey, r storedRecord) {
	set := s.sets[target]
	if set == nil {
		set = make(map[recordKey]storedRecord)
		s.sets[target] = set
	}
	if target.kind == wire.Kind_KEYWORD && r.file != nil && r.words == nil {
		r.words, r.ext = Words(r.file.Name)
		r.codec = normalize(r.file.Codec)
	}
	if len(set) == 0 && s.moving {
		s.moved[target] = true // a target new since the rotation
	}
	cur := s.gen & 1
	r.pages[cur] = pageRank(target.kind, key, &s.secret)
	if s.pageSlot(target) != cur {
		r.pages[cur^1] = pageRank(target.kind, key, &s.prior)
	}
	set[key] = r
	s.count++
	heap.Push(&s.expiry, expiring{r.expires, target, key})
	s.adjustHeld(target.kind, r.groups(), 1)
	s.weigh(target.kind, r, 1)
	s.countCrowd(target, r, 1)
	if target.kind == wire.Kind_MAIL && s.boxes[target] == 0 {
		s.boxes[target] = newEpoch()
	}
	if !placed(target.kind) {
		s.adjust(poolOf(target.kind), r.groups(), 1)
		return
	}
	files := s.roots[target]
	if files == nil {
		files = make(map[[32]byte]map[[32]byte]bool)
		s.roots[target] = files
	}
	if files[key.root] == nil {
		files[key.root] = make(map[[32]byte]bool)
	}
	files[key.root][key.pub] = true
}

// remove drops a held record and returns it.
func (s *recordStore) remove(target recordTarget, key recordKey) storedRecord {
	set := s.sets[target]
	r, found := set[key]
	if !found {
		return r
	}
	delete(set, key)
	if len(set) == 0 {
		delete(s.sets, target)
		delete(s.moved, target)
	}
	s.count--
	s.adjustHeld(target.kind, r.groups(), -1)
	s.weigh(target.kind, r, -1)
	s.countCrowd(target, r, -1)
	if target.kind == wire.Kind_MAIL {
		// An offset into the old sequence would skip mail (mail.md §4).
		if len(set) == 0 {
			delete(s.boxes, target)
		} else {
			s.boxes[target] = newEpoch()
		}
	}
	if !placed(target.kind) {
		s.adjust(poolOf(target.kind), r.groups(), -1)
		return r
	}
	if files := s.roots[target]; files != nil {
		delete(files[key.root], key.pub)
		if len(files[key.root]) == 0 {
			delete(files, key.root)
		}
		if len(files) == 0 {
			delete(s.roots, target)
		}
	}
	return r
}

// insert stores a record, in place of the one held under its key, if there
// is room for it.
func (s *recordStore) insert(target recordTarget, key recordKey, record storedRecord, now time.Time) wire.StoreResult {
	if result := s.room(target, key, record, now); result != wire.StoreResult_STORED {
		return result
	}
	s.remove(target, key)
	s.add(target, key, record)
	return wire.StoreResult_STORED
}

// room makes room for a record, dropping what expired and what lies far when
// it must, and answers STORED when the record fits: within the shares of its
// address and the store's room.
func (s *recordStore) room(target recordTarget, key recordKey, record storedRecord, now time.Time) wire.StoreResult {
	old, found := s.sets[target][key]
	counted := !placed(target.kind)
	over := func() bool {
		return counted && s.overShare(poolOf(target.kind), record.groups(), old.groups()) || s.overWeight(target.kind, record, old)
	}
	// A record in place of a held one takes no further place in the count.
	units := record.units(target.kind)
	noRoom := func() bool {
		had := 0
		if found {
			had = old.units(target.kind)
		}
		return !found && s.count >= s.capacity || units > had && s.units-had+units > s.maxUnits()
	}
	if over() || noRoom() {
		s.sweep(now)
		old, found = s.sets[target][key]
		if over() {
			return s.overResult()
		}
	}
	if noRoom() && (s.evictFar(now) == 0 || noRoom()) {
		return wire.StoreResult_BUSY
	}
	return wire.StoreResult_STORED
}

// A peerStore is one connection-bound record of a Store: SOURCE, the kinds
// stored like it, and FRIEND.
type peerStore struct {
	// pub is the publisher's node ID, then zeros; for an ad its key.
	id, pub [32]byte
	source  *wire.Peer
	name    string
	// http and links came with the record; keep leaves the stored http,
	// links and name where this one has none (a Store with also, §10.3).
	http, links []*wire.HttpSource
	keep        bool
	// ad is the signed ad of PROXY and SVC, ending at until.
	ad     *wire.Signed
	until  time.Time
	sealed []byte
}

// putSource stores a SOURCE record as a Store without also does: a held one
// is replaced whole.
func (s *recordStore) putSource(target recordTarget, source *wire.Peer, name string, ip netip.Addr, now time.Time) wire.StoreResult {
	p := peerStore{source: source, name: name}
	copy(p.id[:], source.Id)
	p.pub = p.id
	return s.putPeer(target, p, ip, now)
}

func (s *recordStore) putPeer(target recordTarget, p peerStore, ip netip.Addr, now time.Time) wire.StoreResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	rule := ruleOf(target.kind)
	key := recordKey{pub: p.id}
	set := s.set(target, now)
	old, held := set[key]
	until := now.Add(rule.lifetime)
	if p.ad != nil {
		if until = p.until; held && !until.After(old.expires) {
			return wire.StoreResult_OLDER
		}
	}
	if p.keep && held {
		if p.name == "" {
			p.name = old.name
		}
		if len(p.http) == 0 {
			p.http = old.x().http
		}
		if len(p.links) == 0 {
			p.links = old.x().links
		}
	}
	origin := s.origin(ip)
	record := storedRecord{pub: p.pub, host: origin.host, site: origin.site, block: origin.block,
		source: p.source, name: p.name, signed: p.ad, expires: until, stored: now}
	if len(p.http)+len(p.links)+len(p.sealed) != 0 {
		record.more = &extra{http: p.http, links: p.links, sealed: p.sealed}
	}
	// Address limits, the store-wide share, then the target's room
	// (ip-diversity.md §2.4).
	if s.overTarget(target, key, origin) || s.overHeldNow(target.kind, origin, old.groups(), now) {
		return wire.StoreResult_REJECTED
	}
	if s.overShareNow(poolSource, origin, old.groups(), now) {
		return s.overResult()
	}
	if s.overWeight(target.kind, record, old) {
		return s.overResult()
	}
	if held || len(set) < rule.max {
		return s.insert(target, key, record, now)
	}
	if !adKind(target.kind) {
		return s.full(target, now)
	}
	victim, ok := s.yieldSite(target, origin.site)
	if !ok {
		return s.full(target, now)
	}
	displaced := s.remove(target, victim)
	result := s.insert(target, key, record, now)
	if result != wire.StoreResult_STORED {
		s.add(target, victim, displaced)
	}
	return result
}

// yieldSite names the record that makes room in a full PROXY or SVC target
// for one from a site holding fewer than the one holding most: of that site
// (ties by the lowest page rank of the site) the record stored longest ago
// goes, tie the lower node ID (proxy.md §9). So a few sites can't lock out
// the rest.
func (s *recordStore) yieldSite(target recordTarget, site netip.Prefix) (recordKey, bool) {
	set := s.sets[target]
	sites := make(map[netip.Prefix]int)
	for _, r := range set {
		sites[r.site]++
	}
	var most netip.Prefix
	var rank [32]byte
	for p, n := range sites {
		h := identity.H("ed3k v1 page", s.secret[:], siteBytes(p))
		if !most.IsValid() || n > sites[most] || n == sites[most] && bytes.Compare(h[:], rank[:]) < 0 {
			most, rank = p, h
		}
	}
	if !most.IsValid() || sites[site] >= sites[most] {
		return recordKey{}, false
	}
	var victim *recordKey
	for key, r := range set {
		if r.site != most {
			continue
		}
		if victim == nil || r.stored.Before(set[*victim].stored) ||
			r.stored.Equal(set[*victim].stored) && bytes.Compare(key.pub[:], victim.pub[:]) < 0 {
			victim = &key
		}
	}
	return *victim, true
}

// siteBytes is a site as an input of H.
func siteBytes(site netip.Prefix) []byte { return append(site.Addr().AsSlice(), byte(site.Bits())) }

// putMail stores one sealed MAIL record (mail.md §4): the same bytes again
// change nothing, records only come and expire.
func (s *recordStore) putMail(target recordTarget, sealed []byte, ip netip.Addr, now time.Time) wire.StoreResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := recordKey{pub: identity.H("MyMule mail record", sealed)}
	set := s.set(target, now)
	if _, held := set[key]; held {
		return wire.StoreResult_STORED
	}
	origin := s.origin(ip)
	if s.overTarget(target, key, origin) || s.overHeldNow(target.kind, origin, addressGroups{}, now) {
		return wire.StoreResult_REJECTED
	}
	if s.overShareNow(poolMail, origin, addressGroups{}, now) {
		return s.overResult()
	}
	if len(set) >= ruleOf(target.kind).max {
		return s.full(target, now)
	}
	s.arrivals++
	return s.insert(target, key, storedRecord{pub: key.pub, host: origin.host, site: origin.site, block: origin.block,
		expires: mailEnd(now), stored: now, more: &extra{seq: s.arrivals, sealed: sealed}}, now)
}

// mailEnd is 8 days after arrival, rounded up to the hour, so records of a
// target expire together and mail_epoch changes at most once an hour for it.
func mailEnd(now time.Time) time.Time {
	end := now.Add(ruleOf(wire.Kind_MAIL).lifetime)
	if hour := end.Truncate(time.Hour); hour.Before(end) {
		return hour.Add(time.Hour)
	}
	return end
}

// newEpoch is a random mail_epoch, never 0 (none held).
func newEpoch() uint64 {
	var b [8]byte
	for {
		rand.Read(b[:])
		if epoch := binary.BigEndian.Uint64(b[:]); epoch != 0 {
			return epoch
		}
	}
}

// identical reports a Signed byte-identical to the record held for the
// key, which a node MAY answer OLDER without verifying again (§11 Load;
// review K27). Not for a direct Store meeting a record held via signer: that
// one credits its site (§10.7).
func (s *recordStore) identical(target recordTarget, key recordKey, pub [32]byte, signed *wire.Signed, forwarded bool, now time.Time) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	old, held := s.sets[target][key]
	if !held || !now.Before(old.expires) || old.signed == nil || old.pub != pub || old.forwarded && !forwarded ||
		!bytes.Equal(old.signed.Body, signed.Body) || len(old.signed.Sigs) != len(signed.Sigs) {
		return false
	}
	for i, sig := range signed.Sigs {
		if sig == nil || old.signed.Sigs[i].Alg != sig.Alg || !bytes.Equal(old.signed.Sigs[i].Sig, sig.Sig) {
			return false
		}
	}
	return true
}

// admits reports whether a host may store a signed record now, before its
// signature is verified: one at its share is refused. A key already held
// under the target, as a record or a per-key quota hold, is let through:
// putSigned answers OLDER before any address limit and judges a renewal by
// where the held record came from (ip-diversity.md §2.4; review K40).
func (s *recordStore) admits(target recordTarget, key recordKey, ip netip.Addr, now time.Time) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if r, held := s.sets[target][key]; held && now.Before(r.expires) {
		return true
	}
	if h, held := s.ledgers[target][quotaKey{pub: key.pub, root: key.root}]; held && now.Before(h.until) {
		return true
	}
	return !s.overShare(poolOf(target.kind), s.origin(ip), addressGroups{})
}

// putSigned stores a verified signed record that ends at its expires.
func (s *recordStore) putSigned(target recordTarget, pub [32]byte, ip netip.Addr, signed *wire.Signed, body *wire.Record, level uint8, forwarded bool, now time.Time) wire.StoreResult {
	return s.putUntil(target, pub, ip, signed, body, time.Unix(int64(body.Expires), 0), level, forwarded, now)
}

// putUntil stores a verified signed record until the time its kind allows.
func (s *recordStore) putUntil(target recordTarget, pub [32]byte, ip netip.Addr, signed *wire.Signed, body *wire.Record, until time.Time, level uint8, forwarded bool, now time.Time) wire.StoreResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := signedKey(target.kind, pub, body)
	if !ok {
		return wire.StoreResult_REJECTED
	}
	set := s.set(target, now)
	origin := s.origin(ip)
	old, held := set[key]
	record := newSigned(target.kind, pub, key.root, origin, signed, body, until, level, forwarded, now)
	if held && !supersedes(target.kind, record, old) {
		return wire.StoreResult_OLDER
	}
	rule := ruleOf(target.kind)
	if rule.shape == shapePlaced {
		return s.place(target, key, record, now)
	}
	// Address limits, the store-wide share, then the target's room
	// (ip-diversity.md §2.4).
	if s.overTarget(target, key, origin) || s.overHeldNow(target.kind, origin, old.groups(), now) {
		return wire.StoreResult_REJECTED
	}
	if s.overShareNow(poolSigned, origin, old.groups(), now) {
		return s.overResult()
	}
	if !held && len(set) >= rule.max {
		return s.full(target, now)
	}
	return s.insert(target, key, record, now)
}

// newSigned builds the record held for a verified Signed.
func newSigned(kind wire.Kind, pub, root [32]byte, g addressGroups, signed *wire.Signed, body *wire.Record, until time.Time, level uint8, forwarded bool, now time.Time) storedRecord {
	r := storedRecord{pub: pub, root: root, host: g.host, site: g.site, block: g.block, level: level, forwarded: forwarded,
		signed: signed, expires: until, stored: now}
	switch {
	case kind == wire.Kind_KEYWORD:
		r.file = body.File
	case kind == wire.Kind_ALIAS:
		// Its other fields are in the signed body.
		r.more = &extra{alias: &wire.Alias{Root: body.Alias.GetRoot(), Rel: body.Alias.GetRel(), Entry: body.Alias.GetEntry(), Password: body.Alias.GetPassword()}}
	case kind == wire.Kind_CLAIM:
		r.more = &extra{first: now}
	case ownOrder(kind):
		r.more = &extra{order: orderOf(kind, body, signed.Body)}
	}
	return r
}

// supersedes reports whether a valid record replaces the one held under its
// key (§10.7 Newer): by the kind's own order, or by the later expires; of two
// NAME records else equal the lower body wins (name.md §3.2). A direct Store
// of the very record held through signer goes on too, crediting its own site.
func supersedes(kind wire.Kind, r, old storedRecord) bool {
	c := r.x().order.compare(old.x().order)
	if c == 0 {
		c = r.expires.Compare(old.expires)
	}
	if c != 0 {
		return c > 0
	}
	if ownOrder(kind) {
		if bodies := bytes.Compare(old.signed.Body, r.signed.Body); bodies != 0 {
			return kind == wire.Kind_NAME && bodies > 0
		}
	}
	return old.forwarded && !r.forwarded
}

// place applies the places of §10.8 per entry of a placed kind (a KEYWORD
// file, a MEMBER set, an ALIAS claim tuple, a CLAIM zone): at most
// keepPerFile records of one, chosen by the node-local site rank, never by
// how often a site renews. The per-publisher-key and per-site limits are
// checked first, also for a record that then gets no place (review K22); a
// record that wins no place is answered STORED, or REJECTED when stored with
// signer.
func (s *recordStore) place(target recordTarget, key recordKey, record storedRecord, now time.Time) wire.StoreResult {
	s.pruneLedgers(now)
	s.pruneSites(now)
	s.rotateSecret(now)
	rule := ruleOf(target.kind)
	set := s.sets[target]
	remaining := record.expires.Sub(now)
	mayEvict := func(victim storedRecord) bool {
		return remaining >= min(victim.expires.Sub(now), placedLifetime/2)
	}
	rank := func(site netip.Prefix) [32]byte { return s.keepRank(target.target, key.root, site) }
	worse := func(a, b netip.Prefix) bool {
		ra, rb := rank(a), rank(b)
		return bytes.Compare(ra[:], rb[:]) > 0
	}
	var sameSite, worst *recordKey
	kept := 0
	for pub := range s.roots[target][key.root] {
		other := recordKey{pub: pub, root: key.root}
		if other == key {
			continue
		}
		r := set[other]
		kept++
		// Two of one site rank alike; the one stored longest ago goes (rule 2).
		if r.site == record.site && (sameSite == nil || r.stored.Before(set[*sameSite].stored)) {
			sameSite = &other
		}
		if worst == nil || worse(r.site, set[*worst].site) {
			worst = &other
		}
	}
	// A file already counted for the key or the site adds nothing to it, so
	// re-storing one never meets the limit (review K16).
	byKey, bySite := quotaKey{pub: key.pub, root: key.root}, quotaKey{site: record.site, root: key.root}
	if s.overQuota(target, byKey, rule.perKey) || s.overQuota(target, bySite, rule.perSite) {
		return wire.StoreResult_REJECTED
	}
	// The holds this record charges count in the store-wide shares of its
	// host, site and block until they lapse (review K23).
	ledger := s.ledgers[target]
	charges := 0
	for _, k := range []quotaKey{byKey, bySite} {
		h, found := ledger[k]
		if !found {
			charges++
		}
		if k.charged() && (!found || h.g != record.groups()) && s.overShare(poolSigned, record.groups(), h.g) {
			return s.overResult()
		}
	}
	old, held := set[key]
	if held && target.kind == wire.Kind_CLAIM {
		record.more = &extra{first: old.x().first} // a renewal is no first store
	}
	if kept == 0 && !held && len(s.roots[target]) >= s.targetSize(target.kind) {
		if target.kind != wire.Kind_CLAIM {
			return s.full(target, now)
		}
		if result := s.claimZone(target, key, record, charges, now); result != wire.StoreResult_STORED {
			return result
		}
		// Its holds may stand from the refusals before (claimZone).
	}
	noPlace := func() wire.StoreResult {
		if record.forwarded {
			return wire.StoreResult_REJECTED // signer adds no site (§10.8)
		}
		s.countSite(target, key.root, record, now)
		return wire.StoreResult_STORED
	}
	var victim *recordKey
	switch {
	case held: // rule 1
	case sameSite != nil: // rule 2
		if !mayEvict(set[*sameSite]) {
			return noPlace()
		}
		victim = sameSite
	case kept < keepPerFile: // rule 3, free place
	default: // rule 3, ranked place
		w := set[*worst]
		if !worse(w.site, record.site) || !mayEvict(w) || record.forwarded && w.pub != key.pub {
			return noPlace()
		}
		victim = worst
	}
	if s.ledgerCount+charges > holdsPerRecord*s.capacity {
		// Only many hosts together get here: each host's per-key holds count
		// in its share at every fill level, and the strict shares apply
		// once the ledger is half full (shares).
		return wire.StoreResult_BUSY
	}
	var displaced storedRecord
	if victim != nil {
		displaced = s.remove(target, *victim)
	}
	result := s.insert(target, key, record, now)
	if result != wire.StoreResult_STORED {
		if victim != nil {
			s.add(target, *victim, displaced)
		}
		return result
	}
	// A hold lasts at least half a lifetime from the store and as long as
	// the record may be kept (§10.8 "for at least kind lifetime / 2").
	until := later(now.Add(placedLifetime/2), record.expires)
	s.charge(target, byKey, until, record.groups())
	s.charge(target, bySite, until, record.groups())
	s.adoptRefused(target, key.root)
	if !record.forwarded {
		s.countSite(target, key.root, record, now)
	}
	return wire.StoreResult_STORED
}

// targetSize is how many entries a target of a placed kind holds.
func (s *recordStore) targetSize(kind wire.Kind) int {
	if kind == wire.Kind_KEYWORD {
		return s.levelSize
	}
	return ruleOf(kind).max
}

const (
	placedLifetime = 7 * day // of every placed kind (§10.3)
	keepPerFile    = 3
)

// A quotaKey names one file of one publisher key or of one publisher site.
type quotaKey struct {
	pub  [32]byte
	site netip.Prefix
	root [32]byte
}

// who is the publisher key or site of a quotaKey, without the file.
func (k quotaKey) who() quotaKey { return quotaKey{pub: k.pub, site: k.site} }

// charged: a per-key hold counts in the store-wide share of its address,
// one per keyword record; the per-site hold beside it does not, so a
// keyword record costs one unit, not two (review K41).
func (k quotaKey) charged() bool { return !k.site.IsValid() }

// A hold keeps a file counted for a key or site (§10.8) until it lapses,
// and counts in the store-wide shares of the address that stored it.
type hold struct {
	until time.Time
	g     addressGroups
}

// overQuota reports a record for a file not yet counted for its key or
// site while that one already counts limit files under the target.
func (s *recordStore) overQuota(target recordTarget, k quotaKey, limit int) bool {
	if sited(target.kind) && k.site.IsValid() && s.exempt(k.site) {
		return false // a row of ip-diversity.md §2.4, exempt as every other (§1)
	}
	if _, counted := s.ledgers[target][k]; counted {
		return false
	}
	return s.files[target][k.who()] >= limit
}

func (s *recordStore) charge(target recordTarget, k quotaKey, until time.Time, g addressGroups) {
	ledger := s.ledgers[target]
	if ledger == nil {
		ledger = make(map[quotaKey]hold)
		s.ledgers[target] = ledger
	}
	h, found := ledger[k]
	if !found {
		s.ledgerCount++
		files := s.files[target]
		if files == nil {
			files = make(map[quotaKey]int)
			s.files[target] = files
		}
		files[k.who()]++
	} else if k.charged() {
		s.adjust(poolSigned, h.g, -1)
	}
	if k.charged() {
		s.adjust(poolSigned, g, 1)
	}
	if until.After(h.until) {
		h.until = until
		heap.Push(&s.lapse, lapsing{h.until, target, k})
	}
	h.g = g
	ledger[k] = h
}

// setUntil gives a held hold another end, earlier or later.
func (s *recordStore) setUntil(target recordTarget, k quotaKey, until time.Time) {
	h, found := s.ledgers[target][k]
	if !found || h.until.Equal(until) {
		return
	}
	h.until = until
	s.ledgers[target][k] = h
	heap.Push(&s.lapse, lapsing{until, target, k})
}

func (s *recordStore) dropHold(target recordTarget, k quotaKey) {
	ledger := s.ledgers[target]
	h, found := ledger[k]
	if !found {
		return
	}
	delete(ledger, k)
	if len(ledger) == 0 {
		delete(s.ledgers, target)
	}
	s.ledgerCount--
	if k.charged() {
		s.adjust(poolSigned, h.g, -1)
	}
	files := s.files[target]
	if files[k.who()]--; files[k.who()] <= 0 {
		delete(files, k.who())
	}
	if len(files) == 0 {
		delete(s.files, target)
	}
}

// pruneLedgers drops the holds that lapsed, earliest first.
func (s *recordStore) pruneLedgers(now time.Time) {
	for s.lapse.Len() > 0 && !now.Before(s.lapse[0].until) {
		l := heap.Pop(&s.lapse).(lapsing)
		if h, found := s.ledgers[l.target][l.key]; found && !now.Before(h.until) {
			s.dropHold(l.target, l.key)
		}
	}
	// Renewals push a hold again; rebuild once stale entries dominate.
	if s.lapse.Len() > 2*s.ledgerCount+1024 {
		s.lapse = s.lapse[:0]
		for target, ledger := range s.ledgers {
			for k, h := range ledger {
				s.lapse = append(s.lapse, lapsing{h.until, target, k})
			}
		}
		heap.Init(&s.lapse)
	}
}

type lapsing struct {
	until  time.Time
	target recordTarget
	key    quotaKey
}

type holdHeap []lapsing

func (h holdHeap) Len() int           { return len(h) }
func (h holdHeap) Less(i, j int) bool { return h[i].until.Before(h[j].until) }
func (h holdHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *holdHeap) Push(x any)        { *h = append(*h, x.(lapsing)) }
func (h *holdHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// keepRank is H("ed3k v1 keep", secret ‖ target ‖ file root ‖ site) of §10.8.
func (s *recordStore) keepRank(target ID, root [32]byte, site netip.Prefix) [32]byte {
	return identity.H("ed3k v1 keep", s.secret[:], target[:], root[:], site.Addr().AsSlice(), []byte{byte(site.Bits())})
}

// rotateSecret replaces the secret every 24 h (§10.3 Paging, §10.8). The
// targets held then page by the prior secret until moved, one at a time,
// by searches (movePages); the next secret waits until all have moved. The
// first call keeps the random secret the store started with.
func (s *recordStore) rotateSecret(now time.Time) {
	if s.rotate.IsZero() {
		s.rotate = now.Add(24 * time.Hour)
	}
	if now.Before(s.rotate) || s.moving {
		return
	}
	s.prior = s.secret
	rand.Read(s.secret[:])
	s.gen++
	s.rotate = now.Add(24 * time.Hour)
	if len(s.sets) == 0 {
		return
	}
	s.moving, s.moved = true, make(map[recordTarget]bool)
	s.pending = s.pending[:0]
	for target := range s.sets {
		s.pending = append(s.pending, target)
	}
}

// pageSlot is the slot of pages a target pages by.
func (s *recordStore) pageSlot(target recordTarget) uint64 {
	if s.moving && !s.moved[target] {
		return (s.gen & 1) ^ 1
	}
	return s.gen & 1
}

// pageMoves is how many records one search moves to the new secret.
const pageMoves = 4096

// movePages moves up to pageMoves records to the current secret (§10.3:
// "MAY move targets to a new secret one at a time: a target pages in old
// order until its new one is complete"). Ranks are taken without the
// store's lock, and put in under it pageMoves at a time; a target pages by
// the new secret once all its records have it. Records stored meanwhile get
// both ranks when stored.
func (s *recordStore) movePages() {
	if !s.moveMu.TryLock() {
		return // another search moves them
	}
	defer s.moveMu.Unlock()
	s.mu.Lock()
	gen, secret := s.gen, s.secret
	for s.moving && len(s.moveKeys) == 0 && len(s.pending) > 0 {
		target := s.pending[len(s.pending)-1]
		if set := s.sets[target]; len(set) != 0 && !s.moved[target] {
			for key := range set {
				s.moveKeys = append(s.moveKeys, key)
			}
			break
		}
		s.pending = s.pending[:len(s.pending)-1]
	}
	if !s.moving || len(s.moveKeys) == 0 {
		s.moving, s.moved, s.pending = false, nil, nil
		s.mu.Unlock()
		return
	}
	target := s.pending[len(s.pending)-1]
	keys := s.moveKeys[max(0, len(s.moveKeys)-pageMoves):]
	s.mu.Unlock()
	ranks := make([][32]byte, len(keys))
	for i, key := range keys {
		ranks[i] = pageRank(target.kind, key, &secret)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != gen || !s.moving {
		return
	}
	set := s.sets[target]
	for i, key := range keys {
		if r, held := set[key]; held {
			r.pages[gen&1] = ranks[i]
			set[key] = r
		}
	}
	s.moveKeys = s.moveKeys[:len(s.moveKeys)-len(keys)]
	if len(s.moveKeys) == 0 {
		if len(set) != 0 {
			s.moved[target] = true
		}
		s.pending = s.pending[:len(s.pending)-1]
		if len(s.pending) == 0 {
			s.moving, s.moved, s.pending, s.moveKeys = false, nil, nil, nil
		}
	}
}

// pageRank is a record's place in the paging order of §10.3: a keyword
// record by its root and publisher key, a source or anonymous source by its
// node ID, a note or a set's part by its publisher key. The kinds ordered by
// site count or arrival take no place from it.
func pageRank(kind wire.Kind, key recordKey, secret *[32]byte) [32]byte {
	switch {
	case kind == wire.Kind_KEYWORD:
		return identity.H("ed3k v1 page", secret[:], key.root[:], key.pub[:])
	case ruleOf(kind).shape == shapePeer:
		return identity.H("ed3k v1 page", secret[:], key.pub[:16])
	case kind == wire.Kind_ANON:
		id, _ := identity.NodeID(key.pub[:])
		return identity.H("ed3k v1 page", secret[:], id[:])
	case kind == wire.Kind_NOTE, kind == wire.Kind_PART:
		return identity.H("ed3k v1 page", secret[:], key.pub[:])
	}
	return [32]byte{}
}

// Paging bounds (§10.3 Paging; pages asked of one node are local policy).
const (
	// maxPaged records of a target are paged: a search with a higher
	// offset gets none, so the records a search keeps are bounded.
	maxPaged = 5000
	// maxAnswerLinks is how many http, and how many links, an answer carries
	// (http-source.md §2, hoster.md §2).
	maxAnswerLinks = 16
)

// paged is a record taking part in a search: its place and key.
type paged struct {
	rank [32]byte
	key  recordKey
}

// pageHeap keeps the matches of lowest rank, the highest on top.
type pageHeap []paged

func (h pageHeap) Len() int           { return len(h) }
func (h pageHeap) Less(i, j int) bool { return bytes.Compare(h[i].rank[:], h[j].rank[:]) > 0 }
func (h pageHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *pageHeap) Push(x any)        { *h = append(*h, x.(paged)) }
func (h *pageHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

func matchesQuery(q *wire.Query, f *wire.FileInfo) bool {
	words, ext := Words(f.Name)
	return matchesRecord(q, f, words, ext, normalize(f.Codec))
}

// matchesRecord is matchesQuery with the name's words and extension and
// the normalised codec already taken.
func matchesRecord(q *wire.Query, f *wire.FileInfo, words []string, ext, codec string) bool {
	if f.Size < q.MinSize || q.MaxSize != 0 && f.Size > q.MaxSize || f.Sources < q.MinSources ||
		f.Duration < q.MinDuration || f.Bitrate < q.MinBitrate || q.Codec != "" && codec != q.Codec {
		return false
	}
	if (q.Ext != "" || len(q.Exts) > 0) && (ext == "" || q.Ext != ext && !slices.Contains(q.Exts, ext)) {
		return false
	}
	for _, word := range q.All {
		if !slices.Contains(words, word) {
			return false
		}
	}
	for _, word := range q.None {
		if slices.Contains(words, word) {
			return false
		}
	}
	return true
}

// full answers FULL for a target at its level size (§10.8), per target: the
// store as a whole running out of room is BUSY, never FULL, and never a
// hint to change levels.
func (s *recordStore) full(target recordTarget, now time.Time) wire.StoreResult {
	lifetime := ruleOf(target.kind).lifetime
	if len(s.spill) >= s.capacity {
		for t, end := range s.spill {
			if !now.Before(end) {
				delete(s.spill, t)
			}
		}
		if len(s.spill) >= s.capacity {
			return wire.StoreResult_BUSY
		}
	}
	s.spill[target] = now.Add(lifetime)
	return wire.StoreResult_FULL
}

func (s *recordStore) status(target recordTarget, a *wire.KadAnswer, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a.Spill = now.Before(s.spill[target])
	if target.kind != wire.Kind_KEYWORD {
		return
	}
	s.set(target, now)
	a.Load = uint32(len(s.roots[target]) * 100 / s.levelSize)
}

// heldUntil is the latest end of a record held that the hold stands for.
func (s *recordStore) heldUntil(target recordTarget, k quotaKey, now time.Time) time.Time {
	end := now
	for pub := range s.roots[target][k.root] {
		r := s.sets[target][recordKey{pub: pub, root: k.root}]
		if k.site.IsValid() && r.site == k.site || !k.site.IsValid() && pub == k.pub {
			end = later(end, r.expires)
		}
	}
	return end
}
