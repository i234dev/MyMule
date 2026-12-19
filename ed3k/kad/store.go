package kad

import (
	"bytes"
	"crypto/rand"
	"net/netip"
	"slices"
	"sync"
	"time"

	"mymule/ed3k/identity"
	wire "mymule/ed3k/proto"
)

const maxStoredRecords = 16384

type recordTarget struct {
	target ID
	kind   wire.Kind
}
type recordKey struct {
	pub  [32]byte
	root [32]byte
}
type storedRecord struct {
	level      uint8
	forwarded  bool
	pub        [32]byte
	root       [32]byte
	host, site netip.Prefix
	expires    time.Time
	stored     time.Time
	source     *wire.Peer
	name       string
	signed     *wire.Signed
	file       *wire.FileInfo
}
type recordStore struct {
	spill  map[recordTarget]time.Time
	usage  map[netip.Prefix]int
	mu     sync.Mutex
	sets   map[recordTarget]map[recordKey]storedRecord
	count  int
	secret [32]byte
	rotate time.Time
	// ledgers remember recent keyword stores per publisher key and site.
	ledgers     map[recordTarget]map[quotaKey]time.Time
	ledgerCount int
	// far, when set (not at an index node), measures a target against the
	// node's zone for eviction (docs/store-eviction.md §9).
	far        func(ID, time.Time) (distance ID, ok bool)
	evictPause time.Time
}

func (s *recordStore) set(target recordTarget, now time.Time) map[recordKey]storedRecord {
	set := s.sets[target]
	for key, record := range set {
		if !now.Before(record.expires) {
			delete(set, key)
			s.count--
			s.adjust(record, -1)
		}
	}
	if len(set) == 0 && set != nil {
		delete(s.sets, target)
	}
	return set
}

func (s *recordStore) adjust(r storedRecord, delta int) {
	for _, p := range []netip.Prefix{r.host, r.site} {
		s.usage[p] += delta
		if s.usage[p] == 0 {
			delete(s.usage, p)
		}
	}
}

func (s *recordStore) insert(target recordTarget, key recordKey, record storedRecord, set map[recordKey]storedRecord, now time.Time) wire.StoreResult {
	old, found := set[key]
	if s.usage == nil {
		s.usage = make(map[netip.Prefix]int)
	}
	over := func() bool {
		return old.host != record.host && s.usage[record.host] >= 2048 || old.site != record.site && s.usage[record.site] >= 4096
	}
	if over() || !found && s.count >= maxStoredRecords {
		for t := range s.sets {
			s.set(t, now)
		}
		if over() {
			return wire.StoreResult_REJECTED
		}
	}
	if !found {
		if s.count >= maxStoredRecords && s.evictFar(now) == 0 {
			return wire.StoreResult_BUSY
		}
		s.count++
	} else {
		s.adjust(old, -1)
	}
	s.adjust(record, 1)
	if set == nil {
		set = make(map[recordKey]storedRecord)
	}
	set[key] = record
	s.sets[target] = set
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
	origin := groups(ip)
	hostCount, siteCount := 0, 0
	for other, record := range set {
		if other == key {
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
	if _, held := set[key]; !held && len(set) >= 10000 {
		return s.full(target, now)
	}
	return s.insert(target, key, storedRecord{pub: key.pub, host: origin.host, site: origin.site, source: source, name: name, expires: now.Add(5 * time.Hour)}, set, now)
}

func (s *recordStore) putSigned(target recordTarget, pub [32]byte, ip netip.Addr, signed *wire.Signed, body *wire.Record, level uint8, forwarded bool, now time.Time) wire.StoreResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := recordKey{pub: pub}
	if body.File != nil {
		key.root = [32]byte(body.File.Root)
	}
	set := s.set(target, now)
	origin := groups(ip)
	expiry := time.Unix(int64(body.Expires), 0)
	old, held := set[key]
	if held && (old.expires.After(expiry) || old.expires.Equal(expiry) && (!old.forwarded || forwarded)) {
		return wire.StoreResult_OLDER
	}
	record := storedRecord{pub: pub, root: key.root, host: origin.host, site: origin.site,
		level: level, forwarded: forwarded, signed: signed, file: body.File, expires: expiry, stored: now}
	if target.kind == wire.Kind_NOTE {
		hosts, sites := 0, 0
		for other, r := range set {
			if other == key {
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
		if !held && len(set) >= 64 {
			return s.full(target, now)
		}
		return s.insert(target, key, record, set, now)
	}
	return s.placeKeyword(target, key, record, set, now)
}

// placeKeyword applies the per-file places of §10.8: at most keepPerFile
// records of one file, chosen by the node-local site rank, never by how often
// a site renews. The per-publisher-key and per-site limits are checked first,
// also for a record that then gets no place (review K22); a record that wins
// no place is answered STORED, or REJECTED when stored with signer.
func (s *recordStore) placeKeyword(target recordTarget, key recordKey, record storedRecord, set map[recordKey]storedRecord, now time.Time) wire.StoreResult {
	s.rotateSecret(now)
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
	kept, files := 0, make(map[[32]byte]bool)
	for other, r := range set {
		files[other.root] = true
		if other.root != key.root || other == key {
			continue
		}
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
	if over(s.quotaFiles(target, set, func(r storedRecord) bool { return r.pub == key.pub }, quotaKey{pub: key.pub}, now), key.root, keywordFilesPerKey) ||
		over(s.quotaFiles(target, set, func(r storedRecord) bool { return r.site == record.site }, quotaKey{site: record.site}, now), key.root, keywordFilesPerSite) {
		return wire.StoreResult_REJECTED
	}
	_, held := set[key]
	if kept == 0 && !held && len(files) >= levelSize {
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
	if s.ledgerCount >= maxLedgerEntries {
		s.pruneLedgers(now)
		if s.ledgerCount >= maxLedgerEntries {
			return wire.StoreResult_BUSY
		}
	}
	var displaced storedRecord
	if victim != nil {
		displaced = set[*victim]
		delete(set, *victim)
		s.count--
		s.adjust(displaced, -1)
	}
	result := s.insert(target, key, record, set, now)
	if result != wire.StoreResult_STORED {
		if victim != nil {
			set[*victim] = displaced
			s.sets[target] = set
			s.count++
			s.adjust(displaced, 1)
		}
		return result
	}
	s.charge(target, quotaKey{pub: key.pub, root: key.root}, now)
	s.charge(target, quotaKey{site: record.site, root: key.root}, now)
	return wire.StoreResult_STORED
}

const (
	keywordLifetime     = 7 * 24 * time.Hour
	keepPerFile         = 3
	keywordFilesPerKey  = 1000
	keywordFilesPerSite = 2000
	maxLedgerEntries    = 4 * maxStoredRecords
)

// A quotaKey names one file of one publisher key or of one publisher site.
type quotaKey struct {
	pub  [32]byte
	site netip.Prefix
	root [32]byte
}

// quotaFiles returns the files under target that count for one publisher key
// or site: those with a kept record of it, and those it stored less than half
// a lifetime ago, so short expires cannot recycle the quota (§10.8).
func (s *recordStore) quotaFiles(target recordTarget, set map[recordKey]storedRecord, match func(storedRecord) bool, who quotaKey, now time.Time) map[[32]byte]bool {
	files := make(map[[32]byte]bool)
	for _, r := range set {
		if match(r) {
			files[r.root] = true
		}
	}
	for k, until := range s.ledgers[target] {
		if k.pub == who.pub && k.site == who.site && now.Before(until) {
			files[k.root] = true
		}
	}
	return files
}

// over reports a record for root that would add a file beyond limit.
func over(files map[[32]byte]bool, root [32]byte, limit int) bool {
	return !files[root] && len(files) >= limit
}

func (s *recordStore) charge(target recordTarget, k quotaKey, now time.Time) {
	if s.ledgers == nil {
		s.ledgers = make(map[recordTarget]map[quotaKey]time.Time)
	}
	ledger := s.ledgers[target]
	if ledger == nil {
		ledger = make(map[quotaKey]time.Time)
		s.ledgers[target] = ledger
	}
	if _, found := ledger[k]; !found {
		s.ledgerCount++
	}
	ledger[k] = now.Add(keywordLifetime / 2)
}

func (s *recordStore) pruneLedgers(now time.Time) {
	for target, ledger := range s.ledgers {
		for k, until := range ledger {
			if !now.Before(until) {
				delete(ledger, k)
				s.ledgerCount--
			}
		}
		if len(ledger) == 0 {
			delete(s.ledgers, target)
		}
	}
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

// An index may use a smaller keyword level (§11). The node-wide budget
// remains separate: global exhaustion is BUSY, never a hint to change levels.
const levelSize = 1024

func (s *recordStore) full(target recordTarget, now time.Time) wire.StoreResult {
	if s.spill == nil {
		s.spill = make(map[recordTarget]time.Time)
	}
	lifetime := 7 * 24 * time.Hour
	if target.kind == wire.Kind_SOURCE {
		lifetime = 5 * time.Hour
	}
	if len(s.spill) >= maxStoredRecords {
		for t, end := range s.spill {
			if !now.Before(end) {
				delete(s.spill, t)
			}
		}
		if len(s.spill) >= maxStoredRecords {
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
	roots := make(map[[32]byte]bool)
	for key := range s.set(target, now) {
		roots[key.root] = true
	}
	a.Load = uint32(len(roots) * 100 / levelSize)
}
