package kad

import (
	"bytes"
	"container/heap"
	"crypto/rand"
	"net/netip"
	"slices"
	"sync"
	"time"

	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
)

// Store-wide bounds (docs/store-eviction.md §2, §5; §11 Limits over all
// targets). The store holds capacity records, sized from memory unless
// configured. One publisher host address, site and block may each hold
// only a share of it over all targets, quota holds of §10.8 included: a
// record beyond its share is REJECTED, not BUSY, so one address range can
// no longer fill the node for everyone (review K23, K24). SOURCE records and
// signed records (KEYWORD holds, NOTE) are counted apart, so a host's
// keyword volume never refuses its SOURCE records (review K41).
//
// A Kad router sees a fraction of all targets: 1/16, 1/8 and 1/4 of its
// store per host, site and block once the store is half full
// (docs/store-eviction.md §5), so in a small network a large honest
// publisher is not refused while the node has room. Below half full a looser
// bound still holds, 1/4, 1/4 and 1/2 of the store, so one host never takes
// a router's store or its quota ledger at any fill level. Half full counts
// the records held and the quota holds (at most 2 per record), whichever is
// fuller: holds outlive the records that charged them, so a host replacing
// its own record under fresh publisher keys fills the ledger, not the store
// (internal review 5, item 1). An index node holds every target, so it MUST
// bound them always (§11): up to indexHostRecords per host, as the
// reference index, and is sized larger from memory (1/8 of it, or 524,288
// records where memory is not read).
const (
	minStoreRecords  = 32768
	maxStoreRecords  = 1 << 22
	recordMemory     = 2048    // bytes one held record may take, maps included
	holdMemory       = 512     // bytes one quota hold may take, ledger, files and heap
	holdsPerRecord   = 2       // the ledger holds at most 2 quota holds per record of capacity
	storeMemory      = 32      // a router's store takes at most 1/32 of the memory
	indexMemory      = 8       // an index node's at most 1/8
	minIndexRecords  = 1 << 19 // an index node's store where memory is not read
	indexHostRecords = 100000  // records one host may hold at an index node
	hostShare        = 16      // at a router a host address holds at most 1/16 of capacity
	siteShare        = 8       // a site at most 1/8
	blockShare       = 4       // a block (/16, /32) at most 1/4
	sweepPause       = 10 * time.Second
)

// A pool is counted apart in the store-wide shares.
type pool uint8

const (
	poolSource pool = iota // SOURCE records
	poolSigned             // NOTE records and KEYWORD quota holds
)

func poolOf(kind wire.Kind) pool {
	if kind == wire.Kind_SOURCE {
		return poolSource
	}
	return poolSigned
}

type usageKey struct {
	pool   pool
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
	usage  map[usageKey]int
	mu     sync.Mutex
	sets   map[recordTarget]map[recordKey]storedRecord
	count  int
	secret [32]byte
	rotate time.Time
	swept  time.Time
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
	share, unknown := uint64(storeMemory), 2*minStoreRecords
	if index {
		share, unknown = indexMemory, minIndexRecords
	}
	memory := systemMemory()
	if memory == 0 {
		return unknown
	}
	// Each record of capacity comes with up to two quota holds (§10.8).
	return int(min(max(memory/share/(recordMemory+holdsPerRecord*holdMemory), minStoreRecords), maxStoreRecords))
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
	s.looseHost, s.looseSite, s.looseBlock = max(capacity/4, s.hostLimit), max(capacity/4, s.siteLimit), max(capacity/2, s.blockLimit)
	if config.LevelSize > 0 {
		s.levelSize = config.LevelSize
	}
	s.sets = make(map[recordTarget]map[recordKey]storedRecord)
	s.usage = make(map[usageKey]int)
	s.roots = make(map[recordTarget]map[[32]byte]map[[32]byte]bool)
	s.ledgers = make(map[recordTarget]map[quotaKey]hold)
	s.files = make(map[recordTarget]map[quotaKey]int)
	s.spill = make(map[recordTarget]time.Time)
}

// set returns the records of target, dropping those expired.
func (s *recordStore) set(target recordTarget, now time.Time) map[recordKey]storedRecord {
	for key, record := range s.sets[target] {
		if !now.Before(record.expires) {
			s.remove(target, key)
		}
	}
	return s.sets[target]
}

// sweep drops expired records of every target and lapsed holds, at most
// once per sweepPause: a sender over its share cannot make each request
// walk the whole store (review K27).
func (s *recordStore) sweep(now time.Time) {
	if now.Sub(s.swept) < sweepPause && !now.Before(s.swept) {
		return
	}
	s.swept = now
	for t := range s.sets {
		s.set(t, now)
	}
	s.pruneLedgers(now)
}

func (s *recordStore) adjust(pl pool, g addressGroups, delta int) {
	for _, p := range []netip.Prefix{g.host, g.site, g.block} {
		if !p.IsValid() {
			continue
		}
		k := usageKey{pl, p}
		s.usage[k] += delta
		if s.usage[k] <= 0 {
			delete(s.usage, k)
		}
	}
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
		if l.p.IsValid() && l.p != l.except && s.usage[usageKey{pl, l.p}] >= l.limit {
			return true
		}
	}
	return false
}

// shares returns the store-wide shares in force: at an index node always the
// index ones; at a router 1/16, 1/8 and 1/4 once the store is half full
// (docs/store-eviction.md §5) by records or by quota holds, and the loose
// ones below that.
func (s *recordStore) shares() (host, site, block int) {
	if s.index || 2*s.count >= s.capacity || s.ledgerCount >= holdsPerRecord*s.capacity/2 {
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
	set[key] = r
	s.count++
	if target.kind != wire.Kind_KEYWORD {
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
	}
	s.count--
	if target.kind != wire.Kind_KEYWORD {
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

func (s *recordStore) insert(target recordTarget, key recordKey, record storedRecord, now time.Time) wire.StoreResult {
	old, found := s.sets[target][key]
	counted := target.kind != wire.Kind_KEYWORD
	var except addressGroups
	if found {
		except = old.groups()
	}
	over := func() bool { return counted && s.overShare(poolOf(target.kind), record.groups(), except) }
	if over() || !found && s.count >= s.capacity {
		s.sweep(now)
		if over() {
			return wire.StoreResult_REJECTED
		}
		old, found = s.sets[target][key]
	}
	if !found && s.count >= s.capacity && s.evictFar(now) == 0 {
		return wire.StoreResult_BUSY
	}
	if found {
		s.remove(target, key)
	}
	s.add(target, key, record)
	return wire.StoreResult_STORED
}

func (s *recordStore) putSource(target recordTarget, source *wire.Peer, name string, ip netip.Addr, now time.Time) wire.StoreResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	var key recordKey
	copy(key.pub[:], source.Id)
	set := s.set(target, now)
	if name == "" {
		name = set[key].name
	}
	origin := s.origin(ip)
	hostCount, siteCount := 0, 0
	for other, record := range set {
		if other == key || s.exempt(origin.host) {
			continue
		}
		if record.host == origin.host {
			hostCount++
		}
		if record.site == origin.site {
			siteCount++
		}
	}
	if hostCount >= 8 || siteCount >= 32 {
		return wire.StoreResult_REJECTED
	}
	old, held := set[key]
	if s.overShareNow(poolSource, origin, old.groups(), now) {
		return wire.StoreResult_REJECTED // the store-wide share before the target's room (ip-diversity.md §2.4)
	}
	if !held && len(set) >= 10000 {
		return s.full(target, now)
	}
	return s.insert(target, key, storedRecord{pub: key.pub, host: origin.host, site: origin.site, block: origin.block,
		source: source, name: name, expires: now.Add(5 * time.Hour), stored: now}, now)
}

// identical reports a Signed byte-identical to the record held for the
// key, which a node MAY answer OLDER without verifying again (§11 Load;
// review K27). Not for a direct Store meeting a record held via signer: that
// one credits its site (§10.7).
func (s *recordStore) identical(target recordTarget, key recordKey, signed *wire.Signed, forwarded bool, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, held := s.sets[target][key]
	if !held || !now.Before(old.expires) || old.signed == nil || old.forwarded && !forwarded ||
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
// signature is verified: one at its share gets REJECTED. A key already held
// under the target, as a record or a per-key quota hold, is let through:
// putSigned answers OLDER before any address limit and judges a renewal by
// where the held record came from (ip-diversity.md §2.4; review K40).
func (s *recordStore) admits(target recordTarget, key recordKey, keyed bool, ip netip.Addr, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if keyed {
		if r, held := s.sets[target][key]; held && now.Before(r.expires) {
			return true
		}
		if h, held := s.ledgers[target][quotaKey{pub: key.pub, root: key.root}]; held && now.Before(h.until) {
			return true
		}
	}
	return !s.overShare(poolOf(target.kind), s.origin(ip), addressGroups{})
}

func (s *recordStore) putSigned(target recordTarget, pub [32]byte, ip netip.Addr, signed *wire.Signed, body *wire.Record, level uint8, forwarded bool, now time.Time) wire.StoreResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := recordKey{pub: pub}
	if body.File != nil {
		key.root = [32]byte(body.File.Root)
	}
	set := s.set(target, now)
	origin := s.origin(ip)
	expiry := time.Unix(int64(body.Expires), 0)
	old, held := set[key]
	if held && (old.expires.After(expiry) || old.expires.Equal(expiry) && (!old.forwarded || forwarded)) {
		return wire.StoreResult_OLDER
	}
	record := storedRecord{pub: pub, root: key.root, host: origin.host, site: origin.site, block: origin.block,
		level: level, forwarded: forwarded, signed: signed, file: body.File, expires: expiry, stored: now}
	if target.kind == wire.Kind_NOTE {
		hosts, sites := 0, 0
		for other, r := range set {
			if other == key || s.exempt(origin.host) {
				continue
			}
			if r.host == origin.host {
				hosts++
			}
			if r.site == origin.site {
				sites++
			}
		}
		if hosts >= 4 || sites >= 8 {
			return wire.StoreResult_REJECTED
		}
		var except addressGroups
		if held {
			except = old.groups()
		}
		if s.overShareNow(poolSigned, origin, except, now) {
			return wire.StoreResult_REJECTED // before the target's room (ip-diversity.md §2.4)
		}
		if !held && len(set) >= 64 {
			return s.full(target, now)
		}
		return s.insert(target, key, record, now)
	}
	return s.placeKeyword(target, key, record, now)
}

// placeKeyword applies the per-file places of §10.8: at most keepPerFile
// records of one file, chosen by the node-local site rank, never by how often
// a site renews. The per-publisher-key and per-site limits are checked first,
// also for a record that then gets no place (review K22); a record that wins
// no place is answered STORED, or REJECTED when stored with signer.
func (s *recordStore) placeKeyword(target recordTarget, key recordKey, record storedRecord, now time.Time) wire.StoreResult {
	s.pruneLedgers(now)
	s.rotateSecret(now)
	set := s.sets[target]
	remaining := record.expires.Sub(now)
	mayEvict := func(victim storedRecord) bool {
		return remaining >= min(victim.expires.Sub(now), keywordLifetime/2)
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
	if s.overQuota(target, byKey, keywordFilesPerKey) || s.overQuota(target, bySite, keywordFilesPerSite) {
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
			return wire.StoreResult_REJECTED
		}
	}
	_, held := set[key]
	if kept == 0 && !held && len(s.roots[target]) >= s.levelSize {
		return s.full(target, now)
	}
	noPlace := wire.StoreResult_STORED
	if record.forwarded {
		noPlace = wire.StoreResult_REJECTED // signer adds no site (§10.8)
	}
	var victim *recordKey
	switch {
	case held: // rule 1
	case sameSite != nil: // rule 2
		if !mayEvict(set[*sameSite]) {
			return noPlace
		}
		victim = sameSite
	case kept < keepPerFile: // rule 3, free place
	default: // rule 3, ranked place
		w := set[*worst]
		if !worse(w.site, record.site) || !mayEvict(w) || record.forwarded && w.pub != key.pub {
			return noPlace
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
	until := later(now.Add(keywordLifetime/2), record.expires)
	s.charge(target, byKey, until, record.groups())
	s.charge(target, bySite, until, record.groups())
	return wire.StoreResult_STORED
}

const (
	keywordLifetime     = 7 * 24 * time.Hour
	keepPerFile         = 3
	keywordFilesPerKey  = 1000
	keywordFilesPerSite = 2000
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

func (s *recordStore) rotateSecret(now time.Time) {
	if !now.Before(s.rotate) {
		rand.Read(s.secret[:])
		s.rotate = now.Add(24 * time.Hour)
	}
}

func (s *recordStore) search(target recordTarget, q *wire.Query, answer *wire.KadAnswer, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rotateSecret(now)
	type ranked struct {
		record storedRecord
		rank   [32]byte
	}
	var matches []ranked
	for _, record := range s.set(target, now) {
		var rank [32]byte
		switch target.kind {
		case wire.Kind_KEYWORD:
			if !matchesQuery(q, record.file) {
				continue
			}
			rank = identity.H("ed3k v1 page", s.secret[:], record.root[:], record.pub[:])
		case wire.Kind_NOTE:
			rank = identity.H("ed3k v1 page", s.secret[:], record.pub[:])
		case wire.Kind_SOURCE:
			rank = identity.H("ed3k v1 page", s.secret[:], record.source.Id)
		}
		matches = append(matches, ranked{record, rank})
	}
	slices.SortFunc(matches, func(a, b ranked) int { return bytes.Compare(a.rank[:], b.rank[:]) })
	if uint64(q.Offset) >= uint64(len(matches)) {
		return
	}
	matches = matches[q.Offset:]
	answer.More = len(matches) > 100
	keys := make(map[[32]byte]uint32)
	for _, item := range matches[:min(100, len(matches))] {
		record := item.record
		if record.source != nil {
			answer.Sources = append(answer.Sources, record.source)
			answer.FileNames = append(answer.FileNames, record.name)
			continue
		}
		index, found := keys[record.pub]
		if !found {
			index = uint32(len(answer.Keys))
			keys[record.pub] = index
			answer.Keys = append(answer.Keys, bytes.Clone(record.pub[:]))
		}
		msg := &wire.Signed{Body: record.signed.Body, Sigs: record.signed.Sigs, Key: index}
		if record.file == nil {
			answer.Notes = append(answer.Notes, msg)
		} else {
			answer.Files = append(answer.Files, msg)
		}
	}
}

func matchesQuery(q *wire.Query, f *wire.FileInfo) bool {
	if f.Size < q.MinSize || q.MaxSize != 0 && f.Size > q.MaxSize || f.Sources < q.MinSources ||
		f.Duration < q.MinDuration || f.Bitrate < q.MinBitrate || q.Codec != "" && normalize(f.Codec) != q.Codec {
		return false
	}
	words, ext := Words(f.Name)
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
	lifetime := 7 * 24 * time.Hour
	if target.kind == wire.Kind_SOURCE {
		lifetime = 5 * time.Hour
	}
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
