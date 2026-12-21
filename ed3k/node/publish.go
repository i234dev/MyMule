package node

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math/bits"
	"os"
	"slices"
	"sync"
	"time"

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
	publishStatePurp = "kad-publish"
)

var (
	// publishSpread spreads the first deadlines of targets without a
	// persisted store time over the first 4 h, so a restart does not
	// burst (§10.4 step 1). Tests shorten it.
	publishSpread = 4 * time.Hour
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
	busy    bool      // a job has it
}

// sourceFamily holds the SOURCE targets of one family in sorted order.
type sourceFamily struct {
	ipv6    bool
	targets []*sourceTarget
	jobs    int
	regions map[byte]int  // first byte of the primary target of each running job
	seeds   []kad.Contact // closest set of the last lookup (§10.4, §10.5)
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

// kadPublisher is the state of Advertise's Kad publishing. mu guards every
// field below it; jobs hold it only between their network exchanges.
type kadPublisher struct {
	n      *Node
	report func(error)
	wake   chan struct{} // a job ended

	mu       sync.Mutex
	families [2]*sourceFamily
	names    map[nameKey]time.Time // next store of each keyword record
	words    map[string]bool       // keywords a job is storing
	nameJobs int
	restore  restoreSchedule
	dirty    bool
	jobs     sync.WaitGroup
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
	// keyword and its next store as uint32 Unix seconds.
	Names []byte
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
	names   map[string]time.Time
}

func decodePublishState(s publishState) (map[filehash.Digest]*savedTarget, bool) {
	count := len(s.Roots) / 32
	if s.Version != publishStateVersion || len(s.Roots)%32 != 0 || len(s.Sources) != 16*count {
		return nil, false
	}
	out := make(map[filehash.Digest]*savedTarget, count)
	names := s.Names
	for i := range count {
		saved := &savedTarget{names: make(map[string]time.Time)}
		for f := range 2 {
			at := s.Sources[16*i+8*f:]
			saved.sources[f] = [2]time.Time{fromSeconds(binary.BigEndian.Uint32(at)), fromSeconds(binary.BigEndian.Uint32(at[4:]))}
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
	p := &kadPublisher{n: n, names: make(map[nameKey]time.Time), words: make(map[string]bool), report: report, wake: make(chan struct{}, 1)}
	var saved map[filehash.Digest]*savedTarget
	persisted := false
	if n.config.PublishPath != "" {
		var state publishState
		err := n.publishFile().Load(&state)
		switch {
		case err == nil:
			saved, persisted = decodePublishState(state)
			if !persisted {
				p.warn(checkpoint.ErrInvalid)
			}
		case !errors.Is(err, os.ErrNotExist):
			p.warn(err)
		}
	}
	roots = slices.Clone(roots)
	slices.SortFunc(roots, func(a, b filehash.Digest) int { return bytes.Compare(a[:16], b[:16]) })
	roots = slices.CompactFunc(roots, func(a, b filehash.Digest) bool { return a == b })
	// spread is the first store of a record without a persisted state:
	// spread over the first 4 h when nothing was persisted, at once for a
	// file that is new since the state was saved (§10.4 step 1, a new file
	// is stored at once).
	spread := func(i, count int) time.Time {
		if persisted || count == 0 {
			return now
		}
		return now.Add(publishSpread * time.Duration(i) / time.Duration(count))
	}
	for f := range p.families {
		fam := &sourceFamily{ipv6: f == 1, regions: make(map[byte]int)}
		for i, root := range roots {
			t := &sourceTarget{root: root, id: kad.ID(root[:16]), due: spread(i, len(roots))}
			if s := saved[root]; s != nil {
				// A known root keeps its deadline, also one never
				// stored yet (review router 4).
				t.stored, t.due = s.sources[f][0], s.sources[f][1]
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
				due := spread(i, len(words))
				if s := saved[root]; s != nil {
					if at, ok := s.names[word]; ok && !at.IsZero() {
						due = at
					} else {
						due = now
					}
				}
				p.names[nameKey{root, word}] = due
			}
		}
	}
	return p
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
	words := make(map[filehash.Digest][]string)
	for k := range p.names {
		words[k.root] = append(words[k.root], k.word)
	}
	var roots []filehash.Digest
	for _, t := range p.families[0].targets {
		roots = append(roots, t.root)
	}
	for _, root := range roots {
		state.Roots = append(state.Roots, root[:]...)
		for _, fam := range p.families {
			var stored, due time.Time
			if i := fam.find(kad.ID(root[:16])); i >= 0 {
				stored, due = fam.targets[i].stored, fam.targets[i].due
			}
			state.Sources = binary.BigEndian.AppendUint32(state.Sources, unixSeconds(stored))
			state.Sources = binary.BigEndian.AppendUint32(state.Sources, unixSeconds(due))
		}
		list := words[root]
		slices.Sort(list)
		list = list[:min(len(list), 255)]
		state.Names = append(state.Names, byte(len(list)))
		for _, w := range list {
			w = w[:min(len(w), 255)]
			state.Names = append(state.Names, byte(len(w)))
			state.Names = append(state.Names, w...)
			state.Names = binary.BigEndian.AppendUint32(state.Names, unixSeconds(p.names[nameKey{root, w}]))
		}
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
	out.asked = n.askAll(ctx, request, set.Unqueried[:min(need, len(set.Unqueried))])
	return out
}

// askAll sends request to every contact at once and returns the responsible
// answers of ROUTERs (§10.4).
func (n *Node) askAll(ctx context.Context, request *wire.KadRequest, to []kad.Contact) []kad.Result {
	answers := make([]*wire.KadAnswer, len(to))
	var wg sync.WaitGroup
	for i, c := range to {
		wg.Go(func() {
			if a, router, err := n.routing.Ask(ctx, request, c, n.kadConnect()); err == nil && router && a.Responsible {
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
	return out
}

// batchVerdict judges a batched target by §10.4 step 4.
type batchVerdict int

const (
	batchStored  batchVerdict = iota // stored, or refused by every member: any node would
	batchBusy                        // short only by BUSY: keeps its deadline
	batchOwnLook                     // gets its own lookup
)

// judgeBatch applies §10.4 step 4 to one batched target: members is the
// closest-set members the batch went to, set their answers, further the
// further nodes'. "The others answered REJECTED or OLDER" holds only when
// every member answered: a member that gave no answer did not refuse, so
// one STORED, one REJECTED and six silent members give an own lookup
// (review router d).
func judgeBatch(members int, set, further tally) batchVerdict {
	switch {
	case set.stored+further.stored >= storedQuorum:
		return batchStored
	case set.refused > 0 && set.stored+set.refused == members:
		return batchStored
	case set.busy > 0 && set.stored+set.refused+set.busy == members:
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
		t.due, t.restore = time.Now().Add(storeRetry), false
		p.mu.Unlock()
		return
	}
	peer := n.sourcePeer()
	request := &wire.KadRequest{Kind: wire.Kind_SOURCE, Target: t.id[:], Store: &wire.Store{Source: peer}}
	if name := p.fileName(t.root); name != "" {
		request.Store.FileNames = []string{name}
	}
	p.mu.Lock()
	seeds := slices.Clone(fam.seeds)
	restoring := t.restore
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
	p.mu.Lock()
	p.dirty = true
	if len(set.Closest) > 0 {
		fam.seeds = fam.seeds[:0]
		for _, r := range set.Closest {
			fam.seeds = append(fam.seeds, r.Contact)
		}
	}
	switch {
	case t.restore && !restoring:
		// The own Peer changed while this store was out: stored again
		// with the new one, at once.
	case sourceSucceeded(count, more):
		t.stored, t.due, t.own, t.restore = now, now.Add(sourceRenew), false, false
	default:
		t.due, t.restore = now.Add(storeRetry), false
	}
	var batch []*sourceTarget
	if len(set.Closest) > 0 {
		batch = p.pickBatch(fam, t, set, now)
	}
	p.mu.Unlock()
	if len(batch) > 0 {
		p.batch(ctx, fam, t, batch, set, peer)
	}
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
// one waiting for its own lookup.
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
		if t.busy || t.own || fresh && !t.restore || !distanceLess(t.id, primary.id, radius, primary.id) || p.n.uploads.Info(t.root) == nil {
			continue
		}
		t.busy = true
		batch = append(batch, t)
	}
	return batch
}

// batch sends the batch to every node of the closest set at once in one
// request with want = 0 (§10.4 step 3), and the targets short with
// DECLINED among the answers to the further nodes, then judges each target
// by step 4.
func (p *kadPublisher) batch(ctx context.Context, fam *sourceFamily, primary *sourceTarget, batch []*sourceTarget, set kad.LookupResult, peer *wire.Peer) {
	n := p.n
	defer func() {
		p.mu.Lock()
		for _, t := range batch {
			t.busy = false
		}
		p.mu.Unlock()
	}()
	request := func(first *sourceTarget, rest []*sourceTarget) *wire.KadRequest {
		s := &wire.Store{Source: peer}
		names := []string{""} // entry 0 left as stored by the lookup
		if first != primary {
			names[0] = p.fileName(first.root)
		}
		for _, t := range rest {
			s.Also = append(s.Also, t.id[:]...)
			names = append(names, p.fileName(t.root))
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
	restoring := make([]bool, len(batch))
	for i, t := range batch {
		restoring[i] = t.restore
	}
	p.mu.Unlock()
	answers := n.askAll(ctx, request(primary, batch), members)
	if ctx.Err() != nil {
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
		round := furtherResult{asked: n.askAll(ctx, request(batch[short[0]], rest), to)}
		for j, i := range short {
			more[i] = round.tally(j)
		}
	}
	if ctx.Err() != nil {
		return
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dirty = true
	for i, t := range batch {
		if t.restore && !restoring[i] {
			continue // the own Peer changed meanwhile: stored again at once
		}
		switch judgeBatch(len(members), counts[i], more[i]) {
		case batchStored:
			t.stored, t.due, t.restore = now, now.Add(sourceRenew), false
		case batchBusy:
			// BUSY is transient: the target keeps its deadline.
		default:
			t.own, t.due = true, now // its own lookup, next
		}
	}
}

func (p *kadPublisher) fileName(root filehash.Digest) string {
	if !p.n.config.PublishNames {
		return ""
	}
	if info := p.n.uploads.Info(root); info != nil && len(info.Name) <= 255 {
		return info.Name
	}
	return ""
}

// nextWord picks the keyword whose first record falls due first and takes
// every record of it due within the next 2 h, so the records of one keyword
// go out together and none lapses before the next Store (§10.3 7-day
// records, §10.5; review router 2); p.mu held.
func (p *kadPublisher) nextWord(now time.Time) (string, []nameKey) {
	word := ""
	var first time.Time
	for k, at := range p.names {
		if at.After(now) || p.words[k.word] {
			continue
		}
		if word == "" || at.Before(first) || at.Equal(first) && k.word < word {
			word, first = k.word, at
		}
	}
	if word == "" {
		return "", nil
	}
	var keys []nameKey
	for k, at := range p.names {
		if k.word == word && !at.After(now.Add(keywordRenewal)) {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b nameKey) int {
		if c := p.names[a].Compare(p.names[b]); c != 0 {
			return c
		}
		return bytes.Compare(a.root[:], b.root[:])
	})
	return word, keys[:min(len(keys), maxAlso)]
}

// keywordExpires is the expires to sign for records of word stored now:
// 7 days, or shorter, not under 24 h, so that they come due with the
// keyword's other records and later go out in one Store with them (§10.3
// 7-day records); p.mu held.
func (p *kadPublisher) keywordExpires(word string, taken map[nameKey]bool, now time.Time) time.Time {
	var group time.Time
	for k, at := range p.names {
		if k.word != word || taken[k] || at.Before(now.Add(keywordShortest-keywordRenewal)) {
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
	expires := p.keywordExpires(word, taken, now)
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
		envelope, err := kad.SignRecord(n.key, wire.Kind_KEYWORD, target, 0, &wire.Record{File: info, Expires: uint64(expires.Unix())})
		if err != nil {
			p.warn(err)
			next[k] = expires.Add(-keywordRenewal) // offered again at the next refresh
			continue
		}
		files = append(files, envelope)
		signed = append(signed, k)
	}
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
	for i, k := range signed {
		if retry[i] {
			next[k] = now.Add(storeRetry)
		} else {
			next[k] = expires.Add(-keywordRenewal)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dirty = true
	for k, at := range next {
		if _, ok := p.names[k]; ok { // not removed meanwhile
			p.names[k] = at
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
		// Own Peer changed: every SOURCE record out again, out of turn,
		// those stored less than 2 h ago included (§10.4). A target never
		// stored has no record with the old Peer.
		p.restore.start()
		for f, fam := range p.families {
			for _, t := range fam.targets {
				if active[f] && !t.stored.IsZero() {
					t.restore, t.due = true, now
				}
			}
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
	for p.nameJobs < nameWorkers {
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
	for k := range p.names {
		if k.root == c.root {
			delete(p.names, k)
		}
	}
	if c.add && p.n.config.PublishNames {
		if info := p.n.uploads.Info(c.root); info != nil {
			for _, word := range publicationWords(info.Name) {
				p.names[nameKey{c.root, word}] = now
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
			p.mu.Lock()
			p.restore.change(time.Now())
			p.mu.Unlock()
		case <-shares.wake:
			for _, c := range shares.take() {
				p.share(c, time.Now())
			}
		case <-p.wake:
		case <-tick.C:
		}
	}
}
