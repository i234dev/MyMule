package node

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"math/bits"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/filehash"
	"mymule/ed3k/internal/checkpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// Publishing in Kad: the store walk of §10.4 for SOURCE records and the
// publisher of §10.8 for KEYWORD records. It needs no index node: the
// records go to the closest ROUTERs of their targets, where Search and
// Sources look them up (review 4 scope gap). This build publishes no NOTE
// records.
//
// A scheduler hands due work to a small bounded set of jobs (review router
// 3): up to publishWorkers lookups per family, each on another region of
// the ID space so that their batches do not overlap, and up to nameWorkers
// keyword Stores. Own address changes and newly shared files reach the
// scheduler while jobs run (review router 1).

const (
	sourceRenew      = 4 * time.Hour    // stored again at most this long after a success (§10.4 Deadline)
	storeRetry       = 10 * time.Minute // a store neither stored nor refused (§10.4, §10.8)
	batchFresh       = 2 * time.Hour    // a target stored this recently stays out of a batch (§10.4 step 3)
	keywordRenewal   = 2 * time.Hour    // 7-day records stored again before expires (§10.3)
	keywordShortest  = 24 * time.Hour   // shortest expires a publisher signs (§10.3 7-day records)
	storedQuorum     = 4                // STORED answers a target needs (§10.4 step 4, Declined stores)
	maxFurther       = 4                // further nodes of §10.4 Declined stores
	maxAlso          = 256              // targets in also, records in a Store (§10.3)
	publishWorkers   = 4                // SOURCE lookups at once per family
	nameWorkers      = 2                // keyword Stores at once
	nameWorkersMore  = 8                // keyword Stores at once while renewals queue (review router low)
	nameBacklog      = 30 * time.Minute // a renewal waiting this long calls in nameWorkersMore
	maxGone          = 16384            // unshared records remembered until they expire (§10.7)
	publishStatePurp = "kad-publish"
)

var (
	// publishSpread spreads the first deadlines of targets without a
	// persisted store time over the first 4 h, so a restart does not
	// burst (§10.4 step 1). Tests shorten it.
	publishSpread = 4 * time.Hour
	// publishGap is the most time between two first deadlines: a node
	// with few files spreads them over less than 4 h, so that they are
	// found soon; from 1,440 targets on the 4 h apply (review P3).
	publishGap = 10 * time.Second
	// publishTick is how often the publisher looks for due records.
	publishTick = time.Minute
	// publishSaveEvery is how often the publisher writes its state, when
	// it changed; it is written on shutdown too (review router 5).
	publishSaveEvery = 15 * time.Minute
)

// sourceTarget is one SOURCE target of one family (§10.4).
type sourceTarget struct {
	root    filehash.Digest
	id      kad.ID
	due     time.Time // next store
	stored  time.Time // last successful store
	own     bool      // waits for its own lookup (step 4)
	restore bool      // to be stored again after an own address change
	owed    bool      // its re-store failed: still not fresh for a batch (step 3)
	busy    bool      // a job has it
	// busyWait is the last wait after a round held back only by BUSY with
	// ≥ 1 STORED, doubled by the next such round in a row (Deadline).
	busyWait time.Duration
	// named: a Store sent for it carried a name, so nodes may hold one.
	// Withdrawing it takes a request of its own (step 3).
	named bool
	// peer is the own Peer of the last successful store, nil when not
	// known: the record out there names it (review router 1, 2).
	peer *wire.Peer
}

// sourceFamily holds the SOURCE targets of one family in sorted order.
type sourceFamily struct {
	ipv6    bool
	targets []*sourceTarget
	jobs    int
	regions map[byte]int  // first byte of the primary target of each running job
	seeds   []kad.Contact // closest set of the last lookup (§10.4, §10.5)
}

// postpone puts t off after a round that did not store it (§10.4
// Deadline). A re-store it was part of goes on without it.
func (t *sourceTarget) postpone(at time.Time) {
	t.due = at
	t.owed = t.owed || t.restore
	t.restore = false
}

// heldByBusy puts t off after a round of a batch in which only BUSY held it
// back: 10 min, twice as long each such round in a row up to 4 h while ≥ 1
// node answered STORED, since full nodes stay full for hours and the
// record lives where it was renewed. A deadline later than that is kept
// (§10.4 step 4, Deadline).
func (t *sourceTarget) heldByBusy(stored bool, now time.Time) {
	wait := storeRetry
	if stored {
		wait = min(max(2*t.busyWait, storeRetry), sourceRenew)
		t.busyWait = wait
	} else {
		t.busyWait = 0
	}
	t.postpone(later(t.due, now.Add(wait)))
}

// find returns the index of root's target, or -1.
func (f *sourceFamily) find(id kad.ID) int {
	i, ok := slices.BinarySearchFunc(f.targets, id, func(t *sourceTarget, id kad.ID) int { return bytes.Compare(t.id[:], id[:]) })
	if !ok {
		return -1
	}
	return i
}

type nameKey struct {
	root filehash.Digest
	word string
}

// nameRecord is when one keyword record is stored next.
type nameRecord struct {
	at time.Time
	// renew: the record is out and lapses 2 h after at (§10.3 7-day
	// records); a record never stored has no such deadline.
	renew bool
	// expires is the latest expires signed for this record, zero when none
	// is known: nodes may hold it until then, and answer an earlier one
	// OLDER (§10.7, review P2).
	expires time.Time
}

// priority orders due keyword records: a renewal by when it is due, 2 h
// before it lapses; a record not out yet as if it lapsed 2 h after it is
// due, so that a backlog of new records does not hold back renewals
// (review router low).
func (r nameRecord) priority() time.Time {
	if r.renew {
		return r.at
	}
	return r.at.Add(keywordRenewal)
}

// nameSet holds the keyword records by keyword and by file, and for each
// keyword the earliest renewal and the earliest new record in two heaps,
// so that the scheduler finds the next keyword without scanning every
// record (review router improvement). A change marks its keyword; flush
// brings the heaps up to date.
type nameSet struct {
	byWord map[string]map[filehash.Digest]nameRecord
	byRoot map[filehash.Digest]map[string]bool
	count  int
	dirty  map[string]bool
	renew  wordQueue // per keyword the earliest at of its renewals
	fresh  wordQueue // per keyword the earliest at of its other records
}

func newNameSet() *nameSet {
	return &nameSet{
		byWord: make(map[string]map[filehash.Digest]nameRecord),
		byRoot: make(map[filehash.Digest]map[string]bool),
		dirty:  make(map[string]bool),
		renew:  wordQueue{index: make(map[string]int)},
		fresh:  wordQueue{index: make(map[string]int)},
	}
}

func (s *nameSet) len() int { return s.count }

func (s *nameSet) get(k nameKey) (nameRecord, bool) {
	r, ok := s.byWord[k.word][k.root]
	return r, ok
}

func (s *nameSet) set(k nameKey, r nameRecord) {
	records := s.byWord[k.word]
	if records == nil {
		records = make(map[filehash.Digest]nameRecord)
		s.byWord[k.word] = records
	}
	if _, ok := records[k.root]; !ok {
		s.count++
		if s.byRoot[k.root] == nil {
			s.byRoot[k.root] = make(map[string]bool)
		}
		s.byRoot[k.root][k.word] = true
	}
	records[k.root] = r
	s.dirty[k.word] = true
}

func (s *nameSet) del(k nameKey) {
	records := s.byWord[k.word]
	if _, ok := records[k.root]; !ok {
		return
	}
	s.count--
	delete(records, k.root)
	if len(records) == 0 {
		delete(s.byWord, k.word)
	}
	if words := s.byRoot[k.root]; words != nil {
		delete(words, k.word)
		if len(words) == 0 {
			delete(s.byRoot, k.root)
		}
	}
	s.dirty[k.word] = true
}

// deleteRoot removes every keyword record of root.
func (s *nameSet) deleteRoot(root filehash.Digest) {
	for word := range s.byRoot[root] {
		s.del(nameKey{root, word})
	}
}

// all yields every keyword record.
func (s *nameSet) all(yield func(nameKey, nameRecord) bool) {
	for word, records := range s.byWord {
		for root, r := range records {
			if !yield(nameKey{root, word}, r) {
				return
			}
		}
	}
}

// words returns the keywords of root's records.
func (s *nameSet) words(root filehash.Digest) []string {
	var out []string
	for w := range s.byRoot[root] {
		out = append(out, w)
	}
	return out
}

// flush brings the heaps up to date with the changed keywords.
func (s *nameSet) flush() {
	for word := range s.dirty {
		var renew, fresh time.Time
		for _, r := range s.byWord[word] {
			switch {
			case r.renew && (renew.IsZero() || r.at.Before(renew)):
				renew = r.at
			case !r.renew && (fresh.IsZero() || r.at.Before(fresh)):
				fresh = r.at
			}
		}
		s.renew.update(word, renew)
		s.fresh.update(word, fresh)
	}
	clear(s.dirty)
}

// wordQueue is a min-heap of keywords by a time, ties in keyword order.
type wordQueue struct {
	items []wordItem
	index map[string]int
}

type wordItem struct {
	word string
	at   time.Time
}

func (q *wordQueue) less(i, j int) bool {
	a, b := q.items[i], q.items[j]
	if c := a.at.Compare(b.at); c != 0 {
		return c < 0
	}
	return a.word < b.word
}

func (q *wordQueue) swap(i, j int) {
	q.items[i], q.items[j] = q.items[j], q.items[i]
	q.index[q.items[i].word] = i
	q.index[q.items[j].word] = j
}

func (q *wordQueue) up(i int) {
	for i > 0 {
		parent := (i - 1) / 2
		if !q.less(i, parent) {
			return
		}
		q.swap(i, parent)
		i = parent
	}
}

func (q *wordQueue) down(i int) {
	for {
		least := i
		for _, c := range []int{2*i + 1, 2*i + 2} {
			if c < len(q.items) && q.less(c, least) {
				least = c
			}
		}
		if least == i {
			return
		}
		q.swap(i, least)
		i = least
	}
}

// update sets word's time; a zero time removes it.
func (q *wordQueue) update(word string, at time.Time) {
	i, ok := q.index[word]
	switch {
	case !ok && at.IsZero():
		return
	case !ok:
		q.items = append(q.items, wordItem{word, at})
		q.index[word] = len(q.items) - 1
		q.up(len(q.items) - 1)
	case at.IsZero():
		last := len(q.items) - 1
		q.swap(i, last)
		q.items = q.items[:last]
		delete(q.index, word)
		if i < last {
			q.down(i)
			q.up(i)
		}
	default:
		q.items[i].at = at
		q.down(i)
		q.up(i)
	}
}

// first returns the earliest keyword not in busy. Busy keywords, at most
// the running keyword Stores, are taken off and put back.
func (q *wordQueue) first(busy map[string]bool) (wordItem, bool) {
	var off []wordItem
	defer func() {
		for _, it := range off {
			q.update(it.word, it.at)
		}
	}()
	for len(q.items) > 0 {
		top := q.items[0]
		if !busy[top.word] {
			return top, true
		}
		off = append(off, top)
		q.update(top.word, time.Time{})
	}
	return wordItem{}, false
}

// kadPublisher is the state of Advertise's Kad publishing. mu guards every
// field below it; jobs hold it only between their network exchanges.
type kadPublisher struct {
	n      *Node
	report func(error)
	wake   chan struct{} // a job ended

	mu       sync.Mutex
	families [2]*sourceFamily
	names    *nameSet        // next store of each keyword record
	words    map[string]bool // keywords a job is storing
	nameJobs int
	restore  restoreSchedule
	// gone keeps the latest expires of records no longer renewed, keyword
	// cut to 255 B as in the state: shared again, under another name too,
	// the file must be signed later than that (§10.7, review P2).
	gone map[nameKey]time.Time
	// signFull: until then records not known to be out may be, stored
	// before the state was lost or gone was cut.
	signFull time.Time
	// peer is the own Peer the last own address change was judged by:
	// a signal re-stores only when sourcePeer really differs from it
	// (§10.4 Own address changed, review router 1).
	peer  *wire.Peer
	dirty bool
	jobs  sync.WaitGroup
}

func (n *Node) publishFile() checkpoint.File {
	return checkpoint.File{Path: n.config.PublishPath, Network: n.config.NetworkName, Purpose: publishStatePurp, Key: n.key}
}

// publishState is what PublishPath keeps over a restart (§10.4 step 1), in
// a compact form so that a node sharing many files stays well inside the
// checkpoint size (review router 5): about 50 B per file and 13 B per
// keyword record before base64.
type publishState struct {
	Version int
	// Roots: n × 32 B, every root the publisher knew.
	Roots []byte
	// Sources: per root, per family, the last successful store and the
	// next one, each as uint32 Unix seconds, 0 = none: n × 16 B.
	Sources []byte
	// Names: per root, a count byte, then per keyword a length byte, the
	// keyword and its next store as uint32 Unix seconds. A keyword over
	// 255 B is kept by its first 255 B.
	Names []byte
	// Peers: the distinct own Peers, deterministically marshalled, that
	// the SOURCE records were last stored with; PeerOf: per root, per
	// family, 1 + its index in Peers, 0 = not known (review router 1, 2).
	// Both may be missing: then no Peer is known.
	Peers  [][]byte `json:",omitempty"`
	PeerOf []byte   `json:",omitempty"`
	// Named: per root, bit f set when family f's record may be held with a
	// name; missing = none.
	Named []byte `json:",omitempty"`
	// NameSums: per root, nameSum of its name, 0 = not known.
	NameSums []byte `json:",omitempty"`
	// Held: keyword records that may be held for longer than Names tells
	// (its next store + 2 h), unshared files' included: root, a length
	// byte, the keyword, the expires as uint32 Unix seconds.
	Held []byte `json:",omitempty"`
	// SignFull: kadPublisher.signFull as Unix seconds.
	SignFull uint32 `json:",omitempty"`
}

const publishStateVersion = 2

func unixSeconds(t time.Time) uint32 {
	if t.IsZero() || t.Unix() <= 0 {
		return 0
	}
	return uint32(min(t.Unix(), 1<<32-1))
}

func fromSeconds(s uint32) time.Time {
	if s == 0 {
		return time.Time{}
	}
	return time.Unix(int64(s), 0)
}

// savedTarget is what the state says of one root.
type savedTarget struct {
	sources [2][2]time.Time // per family: stored, due
	peers   [2]*wire.Peer   // per family: Peer of the last store, nil = not known
	named   [2]bool         // per family: may be held with a name
	names   map[string]time.Time
	nameSum uint32 // of the name the records were stored with, 0 = not known
}

// nameSum tells a file's name from another in the saved state; never 0.
func nameSum(name string) uint32 { return max(1, crc32.ChecksumIEEE([]byte(name))) }

// heldKey is the key a record has in kadPublisher.gone and publishState.
func heldKey(k nameKey) nameKey { return nameKey{k.root, k.word[:min(len(k.word), 255)]} }

func appendHeld(b []byte, k nameKey, expires time.Time) []byte {
	k = heldKey(k)
	b = append(b, k.root[:]...)
	b = append(b, byte(len(k.word)))
	b = append(b, k.word...)
	return binary.BigEndian.AppendUint32(b, unixSeconds(expires))
}

// decodeHeld reads publishState.Held; false when it is damaged.
func decodeHeld(b []byte) (map[nameKey]time.Time, bool) {
	out := make(map[nameKey]time.Time)
	for len(b) > 0 {
		if len(b) < 33 || len(b) < 33+int(b[32])+4 {
			return nil, false
		}
		l := int(b[32])
		out[nameKey{filehash.Digest(b[:32]), string(b[33 : 33+l])}] = fromSeconds(binary.BigEndian.Uint32(b[33+l:]))
		b = b[33+l+4:]
	}
	return out, true
}

// name returns the saved next store of word, kept by its first 255 B.
func (s *savedTarget) name(word string) (time.Time, bool) {
	at, ok := s.names[word[:min(len(word), 255)]]
	return at, ok
}

func decodePublishState(s publishState) (map[filehash.Digest]*savedTarget, bool) {
	count := len(s.Roots) / 32
	if s.Version != publishStateVersion || len(s.Roots)%32 != 0 || len(s.Sources) != 16*count {
		return nil, false
	}
	out := make(map[filehash.Digest]*savedTarget, count)
	names := s.Names
	var peers []*wire.Peer
	if len(s.PeerOf) == 2*count {
		for _, b := range s.Peers {
			peer := new(wire.Peer)
			if proto.Unmarshal(b, peer) != nil {
				peer = nil // not known: treated as another Peer
			}
			peers = append(peers, peer)
		}
	}
	for i := range count {
		saved := &savedTarget{names: make(map[string]time.Time)}
		for f := range 2 {
			at := s.Sources[16*i+8*f:]
			saved.sources[f] = [2]time.Time{fromSeconds(binary.BigEndian.Uint32(at)), fromSeconds(binary.BigEndian.Uint32(at[4:]))}
			if peers != nil {
				if k := int(s.PeerOf[2*i+f]); k > 0 && k <= len(peers) {
					saved.peers[f] = peers[k-1]
				}
			}
			saved.named[f] = len(s.Named) == count && s.Named[i]>>f&1 != 0
		}
		if len(s.NameSums) == 4*count {
			saved.nameSum = binary.BigEndian.Uint32(s.NameSums[4*i:])
		}
		if len(names) < 1 {
			return nil, false
		}
		words := int(names[0])
		names = names[1:]
		for range words {
			if len(names) < 1 || len(names) < 1+int(names[0])+4 {
				return nil, false
			}
			l := int(names[0])
			saved.names[string(names[1:1+l])] = fromSeconds(binary.BigEndian.Uint32(names[1+l:]))
			names = names[1+l+4:]
		}
		out[filehash.Digest(s.Roots[32*i:32*i+32])] = saved
	}
	return out, len(names) == 0
}

func newKadPublisher(n *Node, roots []filehash.Digest, report func(error), now time.Time) *kadPublisher {
	p := &kadPublisher{n: n, names: newNameSet(), words: make(map[string]bool), report: report, wake: make(chan struct{}, 1), peer: n.sourcePeer(), gone: make(map[nameKey]time.Time)}
	var saved map[filehash.Digest]*savedTarget
	var held map[nameKey]time.Time
	persisted := false
	// Without the last state, what an earlier run left in the network is
	// not known.
	p.signFull = now.Add(keywordExpiry)
	if n.config.PublishPath != "" {
		var state publishState
		err := n.publishFile().Load(&state)
		switch {
		case err == nil:
			saved, persisted = decodePublishState(state)
			if !persisted {
				p.warn(checkpoint.ErrInvalid)
				break
			}
			var ok bool
			if held, ok = decodeHeld(state.Held); ok {
				p.signFull = fromSeconds(state.SignFull)
			} else {
				held = make(map[nameKey]time.Time)
			}
			for root, s := range saved {
				for word, at := range s.names {
					if k := (nameKey{root, word}); !at.IsZero() {
						held[k] = later(held[k], at.Add(keywordRenewal))
					}
				}
			}
		case !errors.Is(err, os.ErrNotExist):
			p.warn(err)
		}
	}
	roots = slices.Clone(roots)
	slices.SortFunc(roots, func(a, b filehash.Digest) int { return bytes.Compare(a[:16], b[:16]) })
	roots = slices.CompactFunc(roots, func(a, b filehash.Digest) bool { return a == b })
	// spread is the first store of a record without a persisted state:
	// spread over the first 4 h when nothing was persisted, or less for few
	// of them, at once for a file that is new since the state was saved
	// (§10.4 step 1, a new file is stored at once).
	spread := func(i, count int) time.Time {
		if persisted || count == 0 {
			return now
		}
		over := min(publishSpread, publishGap*time.Duration(count))
		return now.Add(over * time.Duration(i) / time.Duration(count))
	}
	for f := range p.families {
		fam := &sourceFamily{ipv6: f == 1, regions: make(map[byte]int)}
		for i, root := range roots {
			t := &sourceTarget{root: root, id: kad.ID(root[:16]), due: spread(i, len(roots))}
			if s := saved[root]; s != nil {
				// A known root keeps its deadline, also one never
				// stored yet (review router 4).
				t.stored, t.due, t.peer, t.named = s.sources[f][0], s.sources[f][1], s.peers[f], s.named[f]
				if t.due.IsZero() {
					t.due = now
				}
			}
			fam.targets = append(fam.targets, t)
		}
		p.families[f] = fam
	}
	if n.config.PublishNames {
		// Records of one keyword share their first deadline, spread per
		// keyword, so they go out in one Store (§10.5, review router 2).
		byWord := make(map[string][]filehash.Digest)
		for _, root := range roots {
			if info := n.uploads.Info(root); info != nil {
				for _, word := range publicationWords(info.Name) {
					byWord[word] = append(byWord[word], root)
				}
			}
		}
		words := slices.Sorted(func(yield func(string) bool) {
			for w := range byWord {
				if !yield(w) {
					return
				}
			}
		})
		for i, word := range words {
			for _, root := range byWord[word] {
				r := nameRecord{at: spread(i, len(words))}
				k := heldKey(nameKey{root, word})
				r.expires = held[k]
				delete(held, k)
				if s := saved[root]; s != nil {
					renamed := s.nameSum != 0 && s.nameSum != nameSum(n.uploads.Info(root).Name)
					if at, ok := s.name(word); ok && !at.IsZero() && !renamed {
						// Persisted: taken as out there, lapsing 2 h
						// after it falls due.
						r.at, r.renew = at, true
					} else {
						// Also one whose name changed meanwhile: the
						// record out there has the old one.
						r.at = now
					}
				}
				p.names.set(nameKey{root, word}, r)
			}
		}
	}
	// The rest: files or names no longer shared.
	for k, expires := range held {
		p.forget(k, expires, now)
	}
	return p
}

// forget notes that record k, no longer renewed here, may be held until
// expires; p.mu held.
func (p *kadPublisher) forget(k nameKey, expires, now time.Time) {
	if !expires.After(now) {
		return
	}
	if len(p.gone) >= maxGone {
		for k, at := range p.gone {
			if !at.After(now) {
				delete(p.gone, k)
			}
		}
	}
	if len(p.gone) >= maxGone {
		// Too many to tell apart: none is signed short until all ended.
		clear(p.gone)
		p.signFull = now.Add(keywordExpiry)
	}
	k = heldKey(k)
	p.gone[k] = later(p.gone[k], expires)
}

// recall takes back what forget noted of k; p.mu held.
func (p *kadPublisher) recall(k nameKey) time.Time {
	k = heldKey(k)
	expires := p.gone[k]
	delete(p.gone, k)
	return expires
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func (p *kadPublisher) warn(err error) {
	if err != nil && p.report != nil {
		p.report(err)
	}
}

// encode returns the state to save; p.mu held.
func (p *kadPublisher) encode() publishState {
	state := publishState{Version: publishStateVersion}
	peerIndex := make(map[string]byte)
	peerOf := func(peer *wire.Peer) byte {
		if peer == nil {
			return 0
		}
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(peer)
		if err != nil {
			return 0
		}
		if k, ok := peerIndex[string(b)]; ok {
			return k
		}
		if len(state.Peers) == 255 {
			return 0
		}
		state.Peers = append(state.Peers, b)
		peerIndex[string(b)] = byte(len(state.Peers))
		return byte(len(state.Peers))
	}
	var roots []filehash.Digest
	for _, t := range p.families[0].targets {
		roots = append(roots, t.root)
	}
	for _, root := range roots {
		state.Roots = append(state.Roots, root[:]...)
		var named byte
		for f, fam := range p.families {
			var stored, due time.Time
			var peer *wire.Peer
			if i := fam.find(kad.ID(root[:16])); i >= 0 {
				stored, due, peer = fam.targets[i].stored, fam.targets[i].due, fam.targets[i].peer
				if fam.targets[i].named {
					named |= 1 << f
				}
			}
			state.Sources = binary.BigEndian.AppendUint32(state.Sources, unixSeconds(stored))
			state.Sources = binary.BigEndian.AppendUint32(state.Sources, unixSeconds(due))
			state.PeerOf = append(state.PeerOf, peerOf(peer))
		}
		state.Named = append(state.Named, named)
		var sum uint32
		if info := p.n.uploads.Info(root); info != nil {
			sum = nameSum(info.Name)
		}
		state.NameSums = binary.BigEndian.AppendUint32(state.NameSums, sum)
		list := p.names.words(root)
		slices.Sort(list)
		list = list[:min(len(list), 255)]
		state.Names = append(state.Names, byte(len(list)))
		for _, w := range list {
			// A keyword over 255 B is kept by its first 255 B, with its
			// own time; newKadPublisher finds it by them (review router
			// low: it was saved without a time and stored again at
			// every restart).
			r, _ := p.names.get(nameKey{root, w})
			short := w[:min(len(w), 255)]
			state.Names = append(state.Names, byte(len(short)))
			state.Names = append(state.Names, short...)
			state.Names = binary.BigEndian.AppendUint32(state.Names, unixSeconds(r.at))
			if unixSeconds(r.expires) > unixSeconds(r.at.Add(keywordRenewal)) {
				state.Held = appendHeld(state.Held, nameKey{root, w}, r.expires)
			}
		}
	}
	for k, expires := range p.gone {
		state.Held = appendHeld(state.Held, k, expires)
	}
	state.SignFull = unixSeconds(p.signFull)
	if len(state.Peers) == 0 {
		state.PeerOf = nil
	}
	return state
}

// save writes the state when it changed since the last save.
func (p *kadPublisher) save() {
	if p.n.config.PublishPath == "" {
		return
	}
	p.mu.Lock()
	if !p.dirty {
		p.mu.Unlock()
		return
	}
	state := p.encode()
	p.dirty = false
	p.mu.Unlock()
	if err := p.n.publishFile().Save(state); err != nil {
		p.warn(err)
		p.mu.Lock()
		p.dirty = true
		p.mu.Unlock()
	}
}

// active reports a family the node can publish in: one whose routing table
// holds a contact. A family without one is not tried and keeps its
// deadlines.
func (n *Node) activeFamily(ipv6 bool) bool {
	return len(n.routing.Table(ipv6).Closest(n.id, 1)) != 0
}

func (n *Node) kadConnect() kad.Connect {
	return func(ctx context.Context, c kad.Contact) (*protocol.Session, func(), error) {
		s, err := n.Connect(ctx, c)
		return s, nil, err
	}
}

// resultAt reads entry i of a store answer (§10.3): missing entries read
// STORED, an unknown value REJECTED.
func resultAt(a *wire.KadAnswer, i int) wire.StoreResult {
	if i >= len(a.Results) {
		return wire.StoreResult_STORED
	}
	if r := a.Results[i]; r <= wire.StoreResult_DECLINED {
		return r
	}
	return wire.StoreResult_REJECTED
}

// tally counts the answers of distinct responsible nodes for one record.
type tally struct {
	stored, declined, busy, refused, full, far int
}

func (t *tally) add(r wire.StoreResult) {
	switch r {
	case wire.StoreResult_STORED:
		t.stored++
	case wire.StoreResult_DECLINED:
		t.declined++
	case wire.StoreResult_BUSY:
		t.busy++
	case wire.StoreResult_REJECTED, wire.StoreResult_OLDER:
		t.refused++
	case wire.StoreResult_FAR:
		t.far++
	default:
		t.full++
	}
}

// counted is how many answers judge a store: BUSY and DECLINED ignored
// (§10.8 Publisher).
func (t tally) counted() int { return t.stored + t.refused + t.full + t.far }

// tallyAt counts entry i of every responsible answer.
func tallyAt(answers []kad.Result, i int) tally {
	var t tally
	for _, r := range answers {
		if r.Answer != nil && r.Answer.Responsible {
			t.add(resultAt(r.Answer, i))
		}
	}
	return t
}

// furtherResult is the one round of §10.4 Declined stores.
type furtherResult struct {
	walked []kad.Result // responsible nodes the walk asked past the closest set
	asked  []kad.Result // nodes newly asked in this round
}

// tally counts record i at the further nodes: those the walk asked that
// answered STORED count first toward the 4, then the newly asked; a FAR
// from a further node is ignored, not replaced (review router 7).
func (f furtherResult) tally(i int) tally {
	t := tallyAt(f.asked, i)
	t.stored = min(t.stored+tallyAt(f.walked, i).stored, maxFurther)
	t.far = 0
	return t
}

// further runs the one round of §10.4 Declined stores for a store lookup
// whose closest set has fewer than 4 STORED for some records, DECLINED among
// the rest: the responsible nodes the walk already asked past the closest
// set took the store too, and those answering STORED count first toward
// the up to 4 further nodes; only the remaining count is asked of the
// unqueried candidates next in distance, once each.
func (n *Node) further(ctx context.Context, set kad.LookupResult, request *wire.KadRequest, short []int) furtherResult {
	out := furtherResult{walked: set.Further}
	need := 0
	for _, i := range short {
		need = max(need, maxFurther-min(tallyAt(set.Further, i).stored, maxFurther))
	}
	out.asked, _ = n.askAll(ctx, request, set.Unqueried[:min(need, len(set.Unqueried))])
	return out
}

// askAll sends request to every contact at once and returns the responsible
// answers of ROUTERs (§10.4), and whether any node answered at all; an Error
// is no answer to a store.
func (n *Node) askAll(ctx context.Context, request *wire.KadRequest, to []kad.Contact) ([]kad.Result, bool) {
	var answered atomic.Bool
	answers := make([]*wire.KadAnswer, len(to))
	var wg sync.WaitGroup
	for i, c := range to {
		wg.Go(func() {
			a, router, err := n.routing.Ask(ctx, request, c, n.kadConnect())
			if err != nil {
				return
			}
			answered.Store(true)
			if router && a.Responsible {
				answers[i] = a
			}
		})
	}
	wg.Wait()
	var out []kad.Result
	for i, a := range answers {
		if a != nil {
			out = append(out, kad.Result{Contact: to[i], Answer: a})
		}
	}
	return out, answered.Load()
}

// batchVerdict judges a batched target by §10.4 step 4.
type batchVerdict int

const (
	batchStored  batchVerdict = iota // stored, or refused by every member: any node would
	batchBusy                        // short only by BUSY: tried again later
	batchOwnLook                     // gets its own lookup
)

// judgeBatch applies §10.4 step 4 to one batched target: members is the
// closest-set members the batch went to, set their answers, further the
// further nodes'. "The others answered REJECTED or OLDER" holds only when
// every member answered: a member that gave no answer did not refuse, so
// one STORED, one REJECTED and six silent members give an own lookup
// (review router d). A set of fewer than 4 members that all answered STORED
// has no others: stored (review P4). BUSY is no reason for an own lookup:
// a target that would be stored had the BUSY nodes taken it waits (review
// P1).
func judgeBatch(members int, set, further tally) batchVerdict {
	stored, busy := set.stored+further.stored, set.busy+further.busy
	switch {
	case stored >= storedQuorum:
		return batchStored
	case members > 0 && set.stored+set.refused == members:
		return batchStored
	case busy > 0 && (stored+busy >= storedQuorum || set.stored+set.refused+set.busy == members):
		return batchBusy
	}
	return batchOwnLook
}

// sourceSucceeded applies §10.4 Deadline to a target's own lookup: a
// responsible answer other than BUSY or DECLINED, or DECLINED from 4
// distinct nodes, further nodes included.
func sourceSucceeded(set, further tally) bool {
	return set.counted() > 0 || further.counted() > 0 || set.declined+further.declined >= storedQuorum
}

// nextSource picks the due target of fam whose deadline comes first,
// ties in sorted order, outside the regions of the jobs running in fam;
// p.mu held.
func (p *kadPublisher) nextSource(fam *sourceFamily, now time.Time) *sourceTarget {
	var best *sourceTarget
	for _, t := range fam.targets {
		if t.busy || t.due.After(now) || fam.regions[t.id[0]] > 0 {
			continue
		}
		if best == nil || t.due.Before(best.due) {
			best = t
		}
	}
	return best
}

// sourceJob stores one SOURCE target of one family by its own lookup, then
// batches the following targets near it (§10.4 Storing many source
// records).
func (p *kadPublisher) sourceJob(ctx context.Context, fam *sourceFamily, t *sourceTarget) {
	n := p.n
	defer p.finish(func() {
		t.busy = false
		fam.jobs--
		if fam.regions[t.id[0]]--; fam.regions[t.id[0]] <= 0 {
			delete(fam.regions, t.id[0])
		}
	})
	if n.uploads.Info(t.root) == nil {
		// Unshared without RemoveShare: looked at again later.
		p.mu.Lock()
		t.postpone(time.Now().Add(storeRetry))
		p.mu.Unlock()
		return
	}
	peer := n.sourcePeer()
	request := &wire.KadRequest{Kind: wire.Kind_SOURCE, Target: t.id[:], Store: &wire.Store{Source: peer}}
	// Without also the record is replaced whole, so its name goes along
	// every time; none clears the one held (§10.3).
	name := n.sourceName(t.root)
	if name != "" {
		request.Store.FileNames = []string{name}
	}
	p.mu.Lock()
	t.named = t.named || name != ""
	seeds := slices.Clone(fam.seeds)
	p.mu.Unlock()
	set, err := n.routing.LookupSet(ctx, request, fam.ipv6, seeds, n.kadConnect())
	if ctx.Err() != nil {
		return
	}
	p.warn(err)
	count := tallyAt(set.Closest, 0)
	var more tally
	if count.stored < storedQuorum && count.declined > 0 {
		more = n.further(ctx, set, request, []int{0}).tally(0)
	}
	now := time.Now()
	current := n.sourcePeer()
	p.mu.Lock()
	p.dirty = true
	if len(set.Closest) > 0 {
		fam.seeds = fam.seeds[:0]
		for _, r := range set.Closest {
			fam.seeds = append(fam.seeds, r.Contact)
		}
	}
	// Its own lookup is done, whatever came of it: when due again it may go
	// in a batch (step 4).
	t.own = false
	if sourceSucceeded(count, more) {
		t.named = name != ""
		p.stored(t, peer, current, now)
	} else {
		t.busyWait = 0
		t.postpone(now.Add(storeRetry))
	}
	var batch []*sourceTarget
	if len(set.Closest) > 0 {
		batch = p.pickBatch(fam, t, set, now)
	}
	p.mu.Unlock()
	if len(batch) > 0 {
		p.batch(ctx, fam, t, batch, set)
	}
}

// stored records a successful store of t with peer; p.mu held. The
// deadline runs from it (§10.4 Deadline), unless the own Peer is current
// no longer: one that changed while the store was out (review router 2).
// Then t goes out again with a running re-store, at once, or else starts
// the next re-store, paced by §10.4 Own address changed.
func (p *kadPublisher) stored(t *sourceTarget, peer, current *wire.Peer, now time.Time) {
	t.stored, t.peer, t.due, t.restore = now, peer, now.Add(sourceRenew), false
	t.owed, t.busyWait = false, 0
	if !peerChanged(peer, current) {
		return
	}
	if p.restore.running {
		t.restore, t.due = true, now
		return
	}
	p.peer = current
	p.restore.change(now)
}

// peerChanged reports an own address change between the Peer a record was
// stored with and the current one (§10.4 Own address changed): an endpoint
// changed, or a family gained or lost its endpoint; every relay of a
// published list is gone; relays where there were none. A new relay list
// that keeps one of the old relays is no change. A Peer not known (nil)
// is taken as changed.
func peerChanged(old, current *wire.Peer) bool {
	if old == nil {
		return true
	}
	return !bytes.Equal(old.Ep4, current.Ep4) || !bytes.Equal(old.Ep6, current.Ep6) ||
		relaysGone(old.Relays4, current.Relays4, 16+6) || relaysGone(old.Relays6, current.Relays6, 16+18)
}

// relaysGone compares two compact relay lists of entries of size bytes.
func relaysGone(old, current []byte, size int) bool {
	if len(old) == 0 || len(current) == 0 {
		return len(old) != len(current)
	}
	for i := 0; i+size <= len(old); i += size {
		for j := 0; j+size <= len(current); j += size {
			if bytes.Equal(old[i:i+size], current[j:j+size]) {
				return false
			}
		}
	}
	return true
}

// finish ends a job: release under p.mu, then wake the scheduler.
func (p *kadPublisher) finish(release func()) {
	p.mu.Lock()
	release()
	p.mu.Unlock()
	select {
	case p.wake <- struct{}{}:
	default:
	}
	p.jobs.Done()
}

// distanceLess reports a ^ x < b ^ y as unsigned bytes.
func distanceLess(a, x, b, y kad.ID) bool {
	for i := range a {
		if da, db := a[i]^x[i], b[i]^y[i]; da != db {
			return da < db
		}
	}
	return false
}

// commonPrefix is the number of leading bits a and b share.
func commonPrefix(a, b kad.ID) int {
	for i := range a {
		if x := a[i] ^ b[i]; x != 0 {
			return 8*i + bits.LeadingZeros8(x)
		}
	}
	return 8 * len(a)
}

// pickBatch chooses the targets following primary in sorted order that
// lie closer to it than the closest set's furthest node, at most 256 (§10.4
// step 3), and marks them busy; p.mu held. A target stored less than 2 h
// ago is left out unless an own address change is being stored, and so is
// one waiting for its own lookup, and one whose record may be held with a
// name it no longer has: only a request of its own clears it (§10.3).
func (p *kadPublisher) pickBatch(fam *sourceFamily, primary *sourceTarget, set kad.LookupResult, now time.Time) []*sourceTarget {
	at := fam.find(primary.id)
	if at < 0 {
		return nil // no longer shared
	}
	last := set.Closest[len(set.Closest)-1].Contact
	radius := kad.RoutingID(last.ID, last.Endpoint.Addr(), p.n.config.NetworkName != "")
	reach := commonPrefix(radius, primary.id)
	var batch []*sourceTarget
	for _, t := range fam.targets[at+1:] {
		// Past primary in sorted order the common prefix only shrinks:
		// once shorter than the radius's, no later target is closer.
		if len(batch) == maxAlso || commonPrefix(t.id, primary.id) < reach {
			break
		}
		fresh := !t.stored.IsZero() && now.Sub(t.stored) < batchFresh
		if t.busy || t.own || fresh && !t.restore && !t.owed || p.withdrawsName(t) || !distanceLess(t.id, primary.id, radius, primary.id) || p.n.uploads.Info(t.root) == nil {
			continue
		}
		t.busy = true
		batch = append(batch, t)
	}
	return batch
}

// withdrawsName reports a target without a name now, whose record may be
// held with one: sent before, or by an earlier share of the file this
// publisher no longer remembers; p.mu held.
func (p *kadPublisher) withdrawsName(t *sourceTarget) bool {
	return (t.named || t.stored.IsZero() && p.n.config.PublishNames) && p.n.sourceName(t.root) == ""
}

// batch sends the batch to every node of the closest set at once in one
// request with want = 0 (§10.4 step 3), and the targets short with
// DECLINED among the answers to the further nodes, then judges each target
// by step 4.
func (p *kadPublisher) batch(ctx context.Context, fam *sourceFamily, primary *sourceTarget, batch []*sourceTarget, set kad.LookupResult) {
	n := p.n
	defer func() {
		p.mu.Lock()
		for _, t := range batch {
			t.busy = false
		}
		p.mu.Unlock()
	}()
	// The own Peer is read as the batch goes out, not before the lookup:
	// a change while the lookup ran is in it (review router 2).
	peer := n.sourcePeer()
	request := func(first *sourceTarget, rest []*sourceTarget) *wire.KadRequest {
		s := &wire.Store{Source: peer}
		names := []string{""} // entry 0 left as stored by the lookup
		if first != primary {
			names[0] = n.sourceName(first.root)
		}
		for _, t := range rest {
			s.Also = append(s.Also, t.id[:]...)
			names = append(names, n.sourceName(t.root))
		}
		if slices.ContainsFunc(names, func(s string) bool { return s != "" }) {
			s.FileNames = names
		}
		return &wire.KadRequest{Kind: wire.Kind_SOURCE, Target: first.id[:], Want: 0, Store: s}
	}
	var members []kad.Contact
	for _, r := range set.Closest {
		members = append(members, r.Contact)
	}
	p.mu.Lock()
	for _, t := range batch {
		t.named = t.named || n.sourceName(t.root) != ""
	}
	p.mu.Unlock()
	answers, answered := n.askAll(ctx, request(primary, batch), members)
	if ctx.Err() != nil {
		return
	}
	if !answered {
		// Nobody answered at all, as in a network blip: no own lookups,
		// all of them again after 10 min (step 4, review P1).
		p.mu.Lock()
		defer p.mu.Unlock()
		p.dirty = true
		at := time.Now().Add(storeRetry)
		for _, t := range batch {
			t.busyWait = 0
			t.postpone(at)
		}
		return
	}
	counts := make([]tally, len(batch))
	more := make([]tally, len(batch))
	for i := range batch {
		counts[i] = tallyAt(answers, 1+i) // entry 0 is the primary target
	}
	// Targets short with DECLINED among the answers go to the further
	// nodes of this lookup: the first still short as the request's target,
	// the rest in also (§10.4 Declined stores).
	var short []int
	for i, c := range counts {
		if c.stored < storedQuorum && c.declined > 0 {
			short = append(short, i)
		}
	}
	if len(short) > 0 {
		var to []kad.Contact
		for _, r := range set.Further {
			to = append(to, r.Contact)
		}
		to = append(to, set.Unqueried...)
		to = to[:min(len(to), maxFurther)]
		var rest []*sourceTarget
		for _, i := range short[1:] {
			rest = append(rest, batch[i])
		}
		// With no rest it has no also and replaces the record whole: it
		// carries everything this node publishes of the file (§10.3).
		asked, _ := n.askAll(ctx, request(batch[short[0]], rest), to)
		round := furtherResult{asked: asked}
		for j, i := range short {
			more[i] = round.tally(j)
		}
	}
	if ctx.Err() != nil {
		return
	}
	now := time.Now()
	current := n.sourcePeer()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dirty = true
	for i, t := range batch {
		switch judgeBatch(len(members), counts[i], more[i]) {
		case batchStored:
			p.stored(t, peer, current, now)
		case batchBusy:
			// Transient: no own lookup because of it.
			t.heldByBusy(counts[i].stored+more[i].stored > 0, now)
		default:
			t.busyWait = 0
			t.own, t.due = true, now // its own lookup, next
		}
	}
}

// sourceName is the name a SOURCE record of root carries (§10.3 Names with
// source records), "" for none.
func (n *Node) sourceName(root filehash.Digest) string {
	if !n.config.PublishNames {
		return ""
	}
	if info := n.uploads.Info(root); info != nil && len(info.Name) <= 255 {
		return info.Name
	}
	return ""
}

// nextWord picks the keyword whose first record falls due first and takes
// every record of it due within the next 2 h, so the records of one keyword
// go out together and none lapses before the next Store (§10.3 7-day
// records, §10.5; review router 2); p.mu held.
//
// Among due keywords a renewal comes first by when it falls due, 2 h
// before it lapses; a keyword with only new records as if it lapsed 2 h
// after it fell due, so that a bulk AddShare does not hold renewals back
// past their end (review router low). Within the 256, too, records go by
// that order. The heaps of p.names find the keyword without a scan of
// every record (review router improvement); p.names flushed.
func (p *kadPublisher) nextWord(now time.Time) (string, []nameKey) {
	renew, okRenew := p.names.renew.first(p.words)
	fresh, okFresh := p.names.fresh.first(p.words)
	okRenew = okRenew && !renew.at.After(now)
	okFresh = okFresh && !fresh.at.After(now)
	var word string
	switch {
	case okRenew && okFresh:
		word = renew.word
		freshAt := fresh.at.Add(keywordRenewal)
		if freshAt.Before(renew.at) || freshAt.Equal(renew.at) && fresh.word < renew.word {
			word = fresh.word
		}
	case okRenew:
		word = renew.word
	case okFresh:
		word = fresh.word
	default:
		return "", nil
	}
	records := p.names.byWord[word]
	var keys []nameKey
	for root, r := range records {
		if !r.at.After(now.Add(keywordRenewal)) {
			keys = append(keys, nameKey{root, word})
		}
	}
	slices.SortFunc(keys, func(a, b nameKey) int {
		if c := records[a.root].priority().Compare(records[b.root].priority()); c != 0 {
			return c
		}
		return bytes.Compare(a.root[:], b.root[:])
	})
	return word, keys[:min(len(keys), maxAlso)]
}

// nameWorkers is how many keyword Stores may run at once: more while a due
// renewal has waited nameBacklog, so that a backlog does not let records
// lapse (§10.3 7-day records, review router low); p.mu held, p.names
// flushed.
func (p *kadPublisher) nameWorkers(now time.Time) int {
	if r, ok := p.names.renew.first(p.words); ok && now.Sub(r.at) >= nameBacklog {
		return nameWorkersMore
	}
	return nameWorkers
}

// keywordExpires is the expires to sign for records of word stored now:
// 7 days, or shorter, not under 24 h, so that they come due with the
// keyword's other records and later go out in one Store with them (§10.3
// 7-day records); p.mu held.
func (p *kadPublisher) keywordExpires(word string, taken map[nameKey]bool, now time.Time) time.Time {
	var group time.Time
	for root, r := range p.names.byWord[word] {
		at := r.at
		if taken[nameKey{root, word}] || at.Before(now.Add(keywordShortest-keywordRenewal)) {
			continue
		}
		if group.IsZero() || at.Before(group) {
			group = at
		}
	}
	if group.IsZero() || group.After(now.Add(keywordExpiry-keywordRenewal)) {
		return now.Add(keywordExpiry)
	}
	return group.Add(keywordRenewal)
}

// signExpires is the expires to sign for record k when its keyword's group
// has group: later than any signed for it before, whatever its name was
// then, or the nodes holding that one answer OLDER and keep it (§10.7,
// review P2). So a record that may be held for longer than group gets the
// full 7 days; p.mu held.
func (p *kadPublisher) signExpires(k nameKey, group, now time.Time) time.Time {
	full := now.Add(keywordExpiry)
	r, _ := p.names.get(k)
	switch {
	case r.expires.IsZero() && now.Before(p.signFull):
		return full
	case r.expires.Unix() < group.Unix() || r.expires.IsZero():
		return group
	case r.expires.Unix() >= full.Unix() && r.expires.Before(full.Add(time.Minute)):
		// Signed within this second: one more, inside the hour storing
		// nodes allow for clocks.
		return r.expires.Add(time.Second)
	}
	return full
}

// nameJob stores the given keyword records of one keyword, at most 256 in
// one Store, in every family the node publishes in, and judges each record
// by §10.8 Publisher.
func (p *kadPublisher) nameJob(ctx context.Context, word string, keys []nameKey, families []bool) {
	n := p.n
	defer p.finish(func() {
		delete(p.words, word)
		p.nameJobs--
	})
	now := time.Now()
	taken := make(map[nameKey]bool)
	for _, k := range keys {
		taken[k] = true
	}
	p.mu.Lock()
	group := p.keywordExpires(word, taken, now)
	expires := make(map[nameKey]time.Time)
	began := make(map[nameKey]time.Time)
	for _, k := range keys {
		r, _ := p.names.get(k)
		expires[k], began[k] = p.signExpires(k, group, now), r.at
	}
	p.mu.Unlock()
	target := kad.KeywordTarget(word, 0)
	var files []*wire.Signed
	var signed []nameKey
	next := make(map[nameKey]time.Time)
	for _, k := range keys {
		info := n.uploads.Info(k.root)
		if info == nil {
			next[k] = now.Add(storeRetry) // unshared without RemoveShare
			continue
		}
		envelope, err := kad.SignRecord(n.key, wire.Kind_KEYWORD, target, 0, &wire.Record{File: info, Expires: uint64(expires[k].Unix())})
		if err != nil {
			p.warn(err)
			next[k] = expires[k].Add(-keywordRenewal) // offered again at the next refresh
			continue
		}
		files = append(files, envelope)
		signed = append(signed, k)
	}
	// From here on nodes may hold them, however the Store is judged.
	p.mu.Lock()
	p.dirty = true
	for _, k := range signed {
		if r, ok := p.names.get(k); ok {
			r.expires = later(r.expires, expires[k])
			p.names.set(k, r)
		} else {
			p.forget(k, expires[k], now)
		}
	}
	p.mu.Unlock()
	retry := make([]bool, len(signed))
	if len(files) > 0 {
		request := &wire.KadRequest{Kind: wire.Kind_KEYWORD, Target: target[:], Store: &wire.Store{Files: files}}
		for _, v6 := range families {
			set, err := n.routing.LookupSet(ctx, request, v6, nil, n.kadConnect())
			if ctx.Err() != nil {
				return
			}
			p.warn(err)
			for i, r := range n.judgeKeywords(ctx, set, request, len(signed)) {
				retry[i] = retry[i] || r
			}
		}
		if ctx.Err() != nil {
			return
		}
	}
	stored := make(map[nameKey]bool)
	for i, k := range signed {
		if retry[i] {
			next[k] = now.Add(storeRetry)
		} else {
			next[k] = expires[k].Add(-keywordRenewal)
			stored[k] = true
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dirty = true
	for k, at := range next {
		// Not removed meanwhile, nor shared again: then it is due anew.
		if r, ok := p.names.get(k); ok && r.at.Equal(began[k]) {
			// Stored or refused: out until expires, renewed 2 h before.
			// A retry stays what it was: a renewal keeps its lapse.
			r.at, r.renew = at, r.renew || stored[k]
			p.names.set(k, r)
		}
	}
}

// judgeKeywords judges each record of a keyword Store in one family by
// §10.8 Publisher and reports those to retry after 10 min: no node
// counted and fewer than 4 declining, further nodes included. Stored or
// refused records are offered again at the next refresh.
func (n *Node) judgeKeywords(ctx context.Context, set kad.LookupResult, request *wire.KadRequest, records int) []bool {
	counts := make([]tally, records)
	more := make([]tally, records)
	var short []int
	for i := range records {
		counts[i] = tallyAt(set.Closest, i)
		if c := counts[i]; c.stored < storedQuorum && c.declined > 0 {
			short = append(short, i)
		}
	}
	if len(short) > 0 {
		round := n.further(ctx, set, request, short)
		for _, i := range short {
			more[i] = round.tally(i)
		}
	}
	retry := make([]bool, records)
	for i := range counts {
		retry[i] = counts[i].counted() == 0 && more[i].counted() == 0 && counts[i].declined+more[i].declined < storedQuorum
	}
	return retry
}

// dispatch starts the jobs that are due, within the bounds of the pool.
func (p *kadPublisher) dispatch(ctx context.Context, now time.Time) {
	n := p.n
	held := n.unreachableSource()
	current := n.sourcePeer()
	var active [2]bool
	var families []bool
	for f, fam := range p.families {
		active[f] = n.activeFamily(fam.ipv6)
		if active[f] {
			families = append(families, fam.ipv6)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.restore.ready(now) && !held {
		// Own Peer changed: every SOURCE record stored with another Peer
		// out again, out of turn, those stored less than 2 h ago included
		// (§10.4). A target never stored has no record with the old Peer;
		// one in a store now is judged when that store ends. When none
		// differs (the Peer came back), this is no re-store: the wait
		// does not grow (review router 1).
		flagged := false
		for f, fam := range p.families {
			for _, t := range fam.targets {
				if active[f] && !t.stored.IsZero() && peerChanged(t.peer, current) {
					t.restore, t.due, flagged = true, now, true
				}
			}
		}
		if flagged {
			p.restore.start()
		} else {
			p.restore.pending = false
		}
	}
	restoring := false
	for f, fam := range p.families {
		// Unreachable source: no SOURCE record while every family is
		// proven closed and no relay is held; due targets go out once it
		// ends (§10.4). Keyword records are stored as usual.
		for !held && active[f] && fam.jobs < publishWorkers {
			t := p.nextSource(fam, now)
			if t == nil {
				break
			}
			t.busy = true
			fam.jobs++
			fam.regions[t.id[0]]++
			p.jobs.Add(1)
			go p.sourceJob(ctx, fam, t)
		}
		for _, t := range fam.targets {
			if t.restore && (held || !active[f]) {
				t.restore = false // not re-stored now; it runs out (§10.4)
			}
			restoring = restoring || t.restore
		}
	}
	if p.restore.running && !restoring {
		// The re-store ended: the next waits from here (§10.4, review
		// router 9).
		p.restore.done(now)
	}
	if len(families) == 0 {
		return
	}
	p.names.flush()
	for p.nameJobs < p.nameWorkers(now) {
		word, keys := p.nextWord(now)
		if word == "" {
			break
		}
		p.words[word] = true
		p.nameJobs++
		p.jobs.Add(1)
		go p.nameJob(ctx, word, keys, families)
	}
}

// ownPeer takes a signal of an own Peer change: a re-store is due only
// when current really differs from the Peer the last change was judged by
// (§10.4 Own address changed; review router 1: every outbound connection
// signalled one, re-storing every SOURCE record in a burst every 4 h).
func (p *kadPublisher) ownPeer(current *wire.Peer, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if peerChanged(p.peer, current) {
		p.peer = current
		p.restore.change(now)
	}
}

// running reports jobs in progress.
func (p *kadPublisher) running() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.nameJobs > 0 || p.families[0].jobs > 0 || p.families[1].jobs > 0
}

// step does the publishing that is due until nothing is due and no job
// runs, or ctx ends. Tests use it; advertiseKad runs the scheduler.
func (p *kadPublisher) step(ctx context.Context) {
	defer p.jobs.Wait()
	for ctx.Err() == nil {
		p.dispatch(ctx, time.Now())
		if !p.running() {
			return
		}
		select {
		case <-ctx.Done():
		case <-p.wake:
		}
	}
}

// share applies a change of the shared files: a new file is stored at
// once, out of turn, its deadline running from that store (§10.4); a
// removed one is no longer stored, its records run out.
func (p *kadPublisher) share(c shareChange, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dirty = true
	id := kad.ID(c.root[:16])
	for _, fam := range p.families {
		i := fam.find(id)
		switch {
		case c.add && i < 0:
			at, _ := slices.BinarySearchFunc(fam.targets, id, func(t *sourceTarget, id kad.ID) int { return bytes.Compare(t.id[:], id[:]) })
			fam.targets = slices.Insert(fam.targets, at, &sourceTarget{root: c.root, id: id, due: now})
		case c.add:
			fam.targets[i].due = now
		case i >= 0:
			fam.targets = slices.Delete(fam.targets, i, i+1)
		}
	}
	for _, word := range p.names.words(c.root) {
		k := nameKey{c.root, word}
		r, _ := p.names.get(k)
		p.forget(k, r.expires, now)
	}
	p.names.deleteRoot(c.root)
	if c.add && p.n.config.PublishNames {
		if info := p.n.uploads.Info(c.root); info != nil {
			for _, word := range publicationWords(info.Name) {
				k := nameKey{c.root, word}
				p.names.set(k, nameRecord{at: now, expires: p.recall(k)})
			}
		}
	}
}

// advertiseKad publishes roots in Kad until ctx ends, and the files that
// AddShare adds meanwhile. It writes its state every 15 min when it
// changed, and once more on the way out.
func (n *Node) advertiseKad(ctx context.Context, roots []filehash.Digest, shares *shareQueue, report func(error)) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(n.ctx, cancel)
	defer stop()
	p := newKadPublisher(n, roots, report, time.Now())
	defer p.save()
	defer p.jobs.Wait()
	tick := time.NewTicker(publishTick)
	defer tick.Stop()
	nextSave := time.Now().Add(publishSaveEvery)
	for {
		now := time.Now()
		p.dispatch(ctx, now)
		if !now.Before(nextSave) {
			p.save()
			nextSave = now.Add(publishSaveEvery)
		}
		select {
		case <-ctx.Done():
			return
		case <-n.kadRefresh:
			p.ownPeer(n.sourcePeer(), time.Now())
		case <-shares.wake:
			for _, c := range shares.take() {
				p.share(c, time.Now())
			}
		case <-p.wake:
		case <-tick.C:
		}
	}
}
