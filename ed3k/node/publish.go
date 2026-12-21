package node

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"slices"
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

const (
	sourceRenew      = 4 * time.Hour    // stored again at most this long after a success (§10.4 Deadline)
	storeRetry       = 10 * time.Minute // a store neither stored nor refused (§10.4, §10.8)
	batchFresh       = 2 * time.Hour    // a target stored this recently stays out of a batch (§10.4 step 3)
	keywordRenewal   = 2 * time.Hour    // 7-day records stored again before expires (§10.3)
	storedQuorum     = 4                // STORED answers a target needs (§10.4 step 4, Declined stores)
	maxFurther       = 4                // further nodes of §10.4 Declined stores
	maxAlso          = 256              // targets in also, records in a Store (§10.3)
	publishStatePurp = "kad-publish"
)

var (
	// publishSpread spreads the first deadlines of targets without a
	// persisted store time over the first 4 h, so a restart does not
	// burst (§10.4 step 1). Tests shorten it.
	publishSpread = 4 * time.Hour
	// publishTick is how often the publisher looks for due records.
	publishTick = time.Minute
)

// sourceTarget is one SOURCE target of one family (§10.4).
type sourceTarget struct {
	root   filehash.Digest
	id     kad.ID
	due    time.Time // next store
	stored time.Time // last successful store
	own    bool      // waits for its own lookup (step 4)
}

// sourceFamily holds the SOURCE targets of one family in sorted order.
type sourceFamily struct {
	ipv6    bool
	targets []*sourceTarget
	burst   bool // re-storing everything after an own address change
}

type nameKey struct {
	root filehash.Digest
	word string
}

// kadPublisher is the state of Advertise's Kad publishing.
type kadPublisher struct {
	n        *Node
	families [2]*sourceFamily
	names    map[nameKey]time.Time // next store of each keyword record
	restore  restoreSchedule
	dirty    bool
	report   func(error)
}

// publishState is what PublishPath keeps over a restart (§10.4 step 1).
type publishState struct {
	Sources [2]map[string]int64 // hex root -> last successful store, Unix seconds
	Names   map[string]int64    // hex root "/" word -> next store, Unix seconds
}

func (n *Node) publishFile() checkpoint.File {
	return checkpoint.File{Path: n.config.PublishPath, Network: n.config.NetworkName, Purpose: publishStatePurp, Key: n.key}
}

func newKadPublisher(n *Node, roots []filehash.Digest, report func(error), now time.Time) *kadPublisher {
	p := &kadPublisher{n: n, names: make(map[nameKey]time.Time), report: report}
	var saved publishState
	persisted := false
	if n.config.PublishPath != "" {
		err := n.publishFile().Load(&saved)
		switch {
		case err == nil:
			persisted = true
		case !errors.Is(err, os.ErrNotExist):
			p.warn(err)
		}
	}
	roots = slices.Clone(roots)
	slices.SortFunc(roots, func(a, b filehash.Digest) int { return bytes.Compare(a[:16], b[:16]) })
	roots = slices.CompactFunc(roots, func(a, b filehash.Digest) bool { return a == b })
	// initial is the first store of a record without a persisted time:
	// spread over the first 4 h when nothing was persisted, at once for a
	// file that is new since the state was saved (§10.4 step 1, a new file
	// is stored at once).
	initial := func(i, count int) time.Time {
		if persisted || count == 0 {
			return now
		}
		return now.Add(publishSpread * time.Duration(i) / time.Duration(count))
	}
	for f := range p.families {
		fam := &sourceFamily{ipv6: f == 1}
		for i, root := range roots {
			t := &sourceTarget{root: root, id: kad.ID(root[:16]), due: initial(i, len(roots))}
			if at, ok := saved.Sources[f][hex.EncodeToString(root[:])]; ok && at > 0 {
				t.stored = time.Unix(at, 0)
				t.due = later(now, t.stored.Add(sourceRenew))
			}
			fam.targets = append(fam.targets, t)
		}
		p.families[f] = fam
	}
	if n.config.PublishNames {
		var keys []nameKey
		for _, root := range roots {
			if info := n.uploads.Info(root); info != nil {
				for _, word := range publicationWords(info.Name) {
					keys = append(keys, nameKey{root, word})
				}
			}
		}
		for i, k := range keys {
			p.names[k] = initial(i, len(keys))
			if at, ok := saved.Names[hex.EncodeToString(k.root[:])+"/"+k.word]; ok && at > 0 {
				p.names[k] = later(now, time.Unix(at, 0))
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

func (p *kadPublisher) save() {
	if !p.dirty || p.n.config.PublishPath == "" {
		return
	}
	state := publishState{Names: make(map[string]int64)}
	for f, fam := range p.families {
		state.Sources[f] = make(map[string]int64)
		for _, t := range fam.targets {
			if !t.stored.IsZero() {
				state.Sources[f][hex.EncodeToString(t.root[:])] = t.stored.Unix()
			}
		}
	}
	for k, at := range p.names {
		state.Names[hex.EncodeToString(k.root[:])+"/"+k.word] = at.Unix()
	}
	p.warn(p.n.publishFile().Save(state))
	p.dirty = false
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
	stored, declined, busy, other, refused int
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
	default:
		t.other++ // FULL, FAR
	}
}

// counted is how many answers judge a store: BUSY and DECLINED ignored
// (§10.8 Publisher).
func (t tally) counted() int { return t.stored + t.refused + t.other }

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

// further runs the one round of §10.4 Declined stores for a store lookup
// whose closest set has fewer than 4 STORED for some records, DECLINED among
// the rest: the responsible nodes the walk already asked past the closest
// set took the store too, and those answering STORED count first toward
// the up to 4 further nodes; only the remaining count is asked of
// unqueried candidates next in distance, once each. short lists the
// records judged; it returns the further nodes' answers.
func (n *Node) further(ctx context.Context, set kad.LookupResult, request *wire.KadRequest, short []int) []kad.Result {
	out := set.Further
	need := 0
	for _, i := range short {
		need = max(need, maxFurther-min(tallyAt(out, i).stored, maxFurther))
	}
	for _, c := range set.Unqueried {
		if need <= 0 || ctx.Err() != nil {
			break
		}
		need--
		answer, router, err := n.routing.Ask(ctx, request, c, n.kadConnect())
		if err == nil && router && answer.Responsible {
			out = append(out, kad.Result{Contact: c, Answer: answer})
		}
	}
	return out
}

// addFurther adds the further nodes' answers for record i, the STORED ones
// up to 4 (§10.4 Declined stores).
func (t *tally) addFurther(more []kad.Result, i int) {
	extra := tallyAt(more, i)
	t.stored += min(extra.stored, maxFurther)
	t.declined += extra.declined
	t.refused += extra.refused
	t.other += extra.other
}

// sourceStep stores the SOURCE target of one family whose deadline comes
// first, then batches the following targets near it (§10.4 Storing many
// source records). It reports whether a target was due.
func (p *kadPublisher) sourceStep(ctx context.Context, fam *sourceFamily, now time.Time) bool {
	n := p.n
	var t *sourceTarget
	at := 0
	for i, c := range fam.targets {
		if n.uploads.Info(c.root) == nil || c.due.After(now) {
			continue
		}
		if t == nil || c.due.Before(t.due) {
			t, at = c, i
		}
	}
	if t == nil {
		fam.burst = false
		return false
	}
	peer := n.sourcePeer()
	request := &wire.KadRequest{Kind: wire.Kind_SOURCE, Target: t.id[:], Store: &wire.Store{Source: peer}}
	if name := p.fileName(t.root); name != "" {
		request.Store.FileNames = []string{name}
	}
	set, err := n.routing.LookupSet(ctx, request, fam.ipv6, nil, n.kadConnect())
	if ctx.Err() != nil {
		return true
	}
	p.warn(err)
	p.dirty = true
	// Own lookup (§10.4 Deadline): succeeded with a responsible answer
	// other than BUSY or DECLINED, or with DECLINED from 4 distinct nodes,
	// further nodes included.
	count := tallyAt(set.Closest, 0)
	if count.stored < storedQuorum && count.declined > 0 {
		count.addFurther(n.further(ctx, set, request, []int{0}), 0)
	}
	if count.counted() > 0 || count.declined >= storedQuorum {
		t.stored, t.due, t.own = now, now.Add(sourceRenew), false
	} else {
		t.due = now.Add(storeRetry)
	}
	if len(set.Closest) > 0 {
		p.batch(ctx, fam, at, set, peer, now)
	}
	return true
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

// batch sends the targets following the primary one in sorted order that
// lie closer to it than the closest set's furthest node, at most 256, to
// every node of that set in one request with want = 0 (§10.4 step 3), then
// judges each target by step 4.
func (p *kadPublisher) batch(ctx context.Context, fam *sourceFamily, at int, set kad.LookupResult, peer *wire.Peer, now time.Time) {
	n := p.n
	primary := fam.targets[at]
	last := set.Closest[len(set.Closest)-1].Contact
	radius := kad.RoutingID(last.ID, last.Endpoint.Addr(), n.config.NetworkName != "")
	var batch []*sourceTarget
	for _, t := range fam.targets[at+1:] {
		if len(batch) == maxAlso {
			break
		}
		if t.own || n.uploads.Info(t.root) == nil || !fam.burst && !t.stored.IsZero() && now.Sub(t.stored) < batchFresh ||
			!distanceLess(t.id, primary.id, primary.id, radius) {
			continue
		}
		batch = append(batch, t)
	}
	if len(batch) == 0 {
		return
	}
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
	ask := func(r *wire.KadRequest, to []kad.Contact) []kad.Result {
		var out []kad.Result
		for _, c := range to {
			if ctx.Err() != nil {
				break
			}
			if a, _, err := n.routing.Ask(ctx, r, c, n.kadConnect()); err == nil && a.Responsible {
				out = append(out, kad.Result{Contact: c, Answer: a})
			}
		}
		return out
	}
	var members []kad.Contact
	for _, r := range set.Closest {
		members = append(members, r.Contact)
	}
	answers := ask(request(primary, batch), members)
	counts := make([]tally, len(batch))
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
		more := ask(request(batch[short[0]], rest), to)
		for j, i := range short {
			counts[i].addFurther(more, j)
		}
	}
	for i, t := range batch {
		c := counts[i]
		switch {
		case c.stored >= storedQuorum, c.refused > 0 && c.declined+c.busy+c.other == 0:
			// Stored, or the others REJECTED or OLDER: any node would too.
			t.stored, t.due = now, now.Add(sourceRenew)
		case c.busy > 0 && c.declined == 0:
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

// nameStep stores the due keyword records of one keyword, at most 256 in
// one Store, in every family the node publishes in, and judges each record
// by §10.8 Publisher. It reports whether a record was due.
func (p *kadPublisher) nameStep(ctx context.Context, now time.Time) bool {
	n := p.n
	word := ""
	var keys []nameKey
	for k, at := range p.names {
		if at.After(now) || n.uploads.Info(k.root) == nil {
			continue
		}
		if word == "" || k.word < word {
			word, keys = k.word, nil
		}
		if k.word == word {
			keys = append(keys, k)
		}
	}
	if word == "" {
		return false
	}
	var families []bool
	for _, v6 := range []bool{false, true} {
		if n.activeFamily(v6) {
			families = append(families, v6)
		}
	}
	if len(families) == 0 {
		for _, k := range keys {
			p.names[k] = now.Add(storeRetry)
		}
		return true
	}
	slices.SortFunc(keys, func(a, b nameKey) int { return bytes.Compare(a.root[:], b.root[:]) })
	keys = keys[:min(len(keys), maxAlso)]
	target := kad.KeywordTarget(word, 0)
	expires := now.Add(keywordExpiry)
	var files []*wire.Signed
	var signed []nameKey
	for _, k := range keys {
		info := n.uploads.Info(k.root)
		envelope, err := kad.SignRecord(n.key, wire.Kind_KEYWORD, target, 0, &wire.Record{File: info, Expires: uint64(expires.Unix())})
		if err != nil {
			p.warn(err)
			p.names[k] = expires.Add(-keywordRenewal) // offered again at the next refresh
			continue
		}
		files = append(files, envelope)
		signed = append(signed, k)
	}
	p.dirty = true
	if len(files) == 0 {
		return true
	}
	request := &wire.KadRequest{Kind: wire.Kind_KEYWORD, Target: target[:], Store: &wire.Store{Files: files}}
	retry := make([]bool, len(signed))
	for _, v6 := range families {
		set, err := n.routing.LookupSet(ctx, request, v6, nil, n.kadConnect())
		if ctx.Err() != nil {
			return true
		}
		p.warn(err)
		counts := make([]tally, len(signed))
		var short []int
		for i := range signed {
			counts[i] = tallyAt(set.Closest, i)
			if c := counts[i]; c.stored < storedQuorum && c.declined > 0 {
				short = append(short, i)
			}
		}
		if len(short) > 0 {
			more := n.further(ctx, set, request, short)
			for _, i := range short {
				counts[i].addFurther(more, i)
			}
		}
		for i, c := range counts {
			// Stored or refused: offered again at the next refresh. No node
			// counted and fewer than 4 declining: again after 10 min.
			if c.counted() == 0 && c.declined < storedQuorum {
				retry[i] = true
			}
		}
	}
	for i, k := range signed {
		if retry[i] {
			p.names[k] = now.Add(storeRetry)
		} else {
			p.names[k] = expires.Add(-keywordRenewal)
		}
	}
	return true
}

// step does the publishing that is due, one lookup at a time, until
// nothing is due or ctx ends.
func (p *kadPublisher) step(ctx context.Context) {
	n := p.n
	for ctx.Err() == nil && n.ctx.Err() == nil {
		now := time.Now()
		if p.restore.ready(now) {
			// Own Peer changed: every SOURCE record out again, out of
			// turn, those stored less than 2 h ago included (§10.4). A
			// target never stored has no record with the old Peer.
			p.restore.done(now)
			for _, fam := range p.families {
				fam.burst = true
				for _, t := range fam.targets {
					if !t.stored.IsZero() {
						t.due = now
					}
				}
			}
		}
		did := false
		// Unreachable source: no SOURCE record while every family is
		// proven closed and no relay is held; due targets go out once it
		// ends (§10.4). Keyword records are stored as usual.
		if !n.unreachableSource() {
			for _, fam := range p.families {
				if n.activeFamily(fam.ipv6) && p.sourceStep(ctx, fam, now) {
					did = true
				}
			}
		}
		if p.nameStep(ctx, now) {
			did = true
		}
		if !did {
			break
		}
	}
	p.save()
}

// advertiseKad publishes roots in Kad until ctx ends.
func (n *Node) advertiseKad(ctx context.Context, roots []filehash.Digest, report func(error)) {
	p := newKadPublisher(n, roots, report, time.Now())
	tick := time.NewTicker(publishTick)
	defer tick.Stop()
	for {
		p.step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-n.ctx.Done():
			return
		case <-n.kadRefresh:
			p.restore.change(time.Now())
		case <-tick.C:
		}
	}
}
