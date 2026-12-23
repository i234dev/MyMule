package node

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/filehash"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transfer"
)

// Review P1, P4, §10.4 step 4: BUSY is no reason for an own lookup, and a
// closest set of fewer than 4 nodes that all answered STORED leaves no
// others to ask.
func TestJudgeBatchBusyAndSmallSets(t *testing.T) {
	for _, test := range []struct {
		name         string
		members      int
		set, further tally
		want         batchVerdict
	}{
		{"1 of 1 stored", 1, tally{stored: 1}, tally{}, batchStored},
		{"3 of 3 stored", 3, tally{stored: 3}, tally{}, batchStored},
		{"2 of 3 stored, 1 silent", 3, tally{stored: 2}, tally{}, batchOwnLook},
		{"2 of 3 stored, 1 busy", 3, tally{stored: 2, busy: 1}, tally{}, batchBusy},
		{"no members", 0, tally{}, tally{}, batchOwnLook},
		{"2 stored, 3 busy, 3 silent", 8, tally{stored: 2, busy: 3}, tally{}, batchBusy},
		{"3 stored, 1 busy, 4 declined", 8, tally{stored: 3, busy: 1, declined: 4}, tally{}, batchBusy},
		{"3 stored, 5 declined, further busy", 8, tally{stored: 3, declined: 5}, tally{busy: 1}, batchBusy},
		{"1 stored, 1 busy, 6 full", 8, tally{stored: 1, busy: 1, full: 6}, tally{}, batchOwnLook},
	} {
		if got := judgeBatch(test.members, test.set, test.further); got != test.want {
			t.Errorf("%s: %v, want %v", test.name, got, test.want)
		}
	}
}

// batchSetup is a publisher with a batch of two targets whose deadline is
// past, and 8 scripted closest-set members.
func batchSetup(t *testing.T, answer func(member int, r *wire.KadRequest) (proto.Message, error)) (*kadPublisher, *sourceTarget, []*sourceTarget, kad.LookupResult) {
	t.Helper()
	n, _ := testNode(t, false)
	p := newKadPublisher(n, nil, nil, time.Now())
	fam := p.families[0]
	past := time.Now().Add(-time.Minute)
	for i := range 3 {
		fam.targets = append(fam.targets, &sourceTarget{id: kad.ID{0x10, byte(i)}, due: past})
	}
	var set kad.LookupResult
	for i := range 8 {
		c, _ := fakeKadNode(t, &wire.Hello{Caps: 1, Nat: 1}, false, func(r *wire.KadRequest) (proto.Message, error) { return answer(i, r) })
		set.Closest = append(set.Closest, kad.Result{Contact: c, Answer: &wire.KadAnswer{Responsible: true}})
	}
	return p, fam.targets[0], fam.targets[1:], set
}

// dueIn checks a target's next store against a wait counted from a moment
// between before and now.
func dueIn(t *testing.T, target *sourceTarget, wait time.Duration, before time.Time) {
	t.Helper()
	if target.due.Before(before.Add(wait)) || target.due.After(time.Now().Add(wait)) {
		t.Fatalf("due in %v, want %v", target.due.Sub(before), wait)
	}
}

// Review P1 (a), §10.4 step 4 and Deadline: batched targets held back only
// by BUSY whose deadline is past get no own lookup and wait 10 min, twice
// as long each such round in a row up to 4 h while a node answered STORED,
// and plain 10 min when none did.
func TestBatchBusyWaits(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	var stored atomic.Bool
	stored.Store(true)
	p, primary, batch, set := batchSetup(t, func(member int, r *wire.KadRequest) (proto.Message, error) {
		results := []wire.StoreResult{wire.StoreResult_STORED}
		for range len(r.GetStore().GetAlso()) / 16 {
			if member == 0 && stored.Load() {
				results = append(results, wire.StoreResult_STORED)
			} else {
				results = append(results, wire.StoreResult_BUSY)
			}
		}
		return &wire.KadAnswer{Responsible: true, Results: results}, nil
	})
	fam := p.families[0]
	round := func(want time.Duration) {
		t.Helper()
		before := time.Now()
		for _, target := range batch {
			target.due = before.Add(-time.Minute)
		}
		p.batch(ctx, fam, primary, batch, set)
		for _, target := range batch {
			if target.own || !target.stored.IsZero() {
				t.Fatal("BUSY: own lookup or stored", target.own, target.stored)
			}
			dueIn(t, target, want, before)
		}
	}
	for _, minutes := range []int{10, 20, 40, 80, 160, 240, 240} {
		round(time.Duration(minutes) * time.Minute)
	}
	stored.Store(false)
	round(storeRetry)
	round(storeRetry)
	stored.Store(true)
	round(storeRetry)
	round(2 * storeRetry)
}

// Review P1 (b), §10.4 step 4: when no node answers the batch, no target
// gets an own lookup; all are tried again after 10 min and stay eligible
// for a batch, also those of a re-store stored less than 2 h ago.
func TestBatchNobodyAnswers(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	p, primary, batch, set := batchSetup(t, func(int, *wire.KadRequest) (proto.Message, error) {
		return nil, &protocol.RemoteError{Code: wire.Error_BUSY}
	})
	batch[1].stored, batch[1].restore = time.Now().Add(-time.Minute), true
	before := time.Now()
	p.batch(ctx, p.families[0], primary, batch, set)
	for _, target := range batch {
		if target.own || target.busy || target.restore {
			t.Fatalf("own %v busy %v restore %v", target.own, target.busy, target.restore)
		}
		dueIn(t, target, storeRetry, before)
	}
	if !batch[1].owed {
		t.Fatal("re-store lost: the target counts as fresh and would need its own lookup")
	}
}

// §10.4 step 3, §10.3: an own lookup's Store carries the file name every
// time; a target whose record may be held with a name it no longer has is
// left out of batches until its own request, without also, cleared it.
func TestWithdrawnNameGoesAlone(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	n, _ := testNode(t, false)
	n.config.PublishPath = t.TempDir() + "/publish"
	n.config.PublishNames = true
	roots := sharedFiles(t, n, 3, func(i int) string { return fmt.Sprintf("named%d", i) })
	now := time.Now()
	p := newKadPublisher(n, roots, nil, now)
	var mu sync.Mutex
	var stores []*wire.Store
	var members []kad.Contact
	for range 8 {
		c, _ := fakeKadNode(t, &wire.Hello{Caps: 1, Nat: 1}, false, func(r *wire.KadRequest) (proto.Message, error) {
			mu.Lock()
			stores = append(stores, r.Store)
			mu.Unlock()
			return &wire.KadAnswer{Responsible: true}, nil
		})
		members = append(members, c)
	}
	run := func(target *sourceTarget) []*wire.Store {
		fam := p.families[0]
		fam.seeds = members
		mu.Lock()
		stores = nil
		mu.Unlock()
		p.mu.Lock()
		target.busy = true
		fam.jobs++
		fam.regions[target.id[0]]++
		p.jobs.Add(1)
		p.mu.Unlock()
		p.sourceJob(ctx, fam, target)
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(stores)
	}
	adjacent := func() []*sourceTarget {
		targets := p.families[0].targets
		for i, target := range targets {
			target.id = kad.ID{0x55, 15: byte(i)}
			target.stored = time.Time{}
		}
		return targets
	}
	targets := adjacent()
	for _, s := range run(targets[0]) {
		if len(s.Also) == 0 && (len(s.FileNames) != 1 || !strings.HasPrefix(s.FileNames[0], "named")) {
			t.Fatal("Store without also carries no name:", s.FileNames)
		}
	}
	for _, target := range targets {
		if !target.named || target.stored.IsZero() {
			t.Fatal("name not noted", target.named, target.stored)
		}
	}
	// Restore the ids, save, and start again with names turned off.
	for _, target := range targets {
		target.id = kad.ID(target.root[:16])
	}
	p.dirty = true
	p.save()
	n.config.PublishNames = false
	p = newKadPublisher(n, roots, nil, now)
	targets = adjacent()
	for _, target := range targets {
		if !target.named {
			t.Fatal("name forgotten over a restart")
		}
	}
	for _, s := range run(targets[0]) {
		if len(s.Also) != 0 || len(s.FileNames) != 0 {
			t.Fatal("withdrawing targets batched", len(s.Also)/16, s.FileNames)
		}
	}
	if targets[0].named || !targets[1].named || !targets[1].stored.IsZero() {
		t.Fatal("own request did not clear the name, or the others were taken")
	}
	run(targets[1])
	// Cleared now: both go in the last one's batch again.
	targets[2].id, targets[0].id = targets[0].id, targets[2].id
	targets[0], targets[2] = targets[2], targets[0]
	targets[1].stored, targets[2].stored = time.Time{}, time.Time{}
	batched := 0
	for _, s := range run(targets[0]) {
		batched = max(batched, len(s.Also)/16)
	}
	if batched != 2 {
		t.Fatalf("%d of 2 targets batched once their names were cleared", batched)
	}
}

// §10.3: a Store without also replaces the record whole, so the one at the
// index node carries the name too: a node that is index node and ROUTER
// would otherwise clear the name stored through Kad.
func TestAnnounceCarriesName(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	n, _ := testNode(t, false)
	n.config.PublishNames = true
	root := sharedFiles(t, n, 1, func(int) string { return "indexed name" })[0]
	var names []string
	index, served := fakeIndexNode(t, func(r *wire.KadRequest) (proto.Message, error) {
		names = r.GetStore().GetFileNames()
		return &wire.KadAnswer{Responsible: true}, nil
	})
	n.config.Indexes = []kad.Contact{index}
	if err := n.Announce(ctx, root); err != nil || served.Load() != 1 {
		t.Fatal(served.Load(), err)
	}
	if len(names) != 1 || names[0] != "indexed name" {
		t.Fatal("names", names)
	}
}

// Review P3, §10.4 step 1: without a saved state few files are out within
// minutes, by every word; a large library still spreads over 4 h.
func TestFirstDeadlinesScale(t *testing.T) {
	n, _ := testNode(t, false)
	n.config.PublishNames = true
	roots := sharedFiles(t, n, 3, func(i int) string { return fmt.Sprintf("first second third%d", i) })
	now := time.Now()
	p := newKadPublisher(n, roots, nil, now)
	for _, target := range p.families[0].targets {
		if target.due.After(now.Add(time.Minute)) {
			t.Fatal("3 files: SOURCE store in", target.due.Sub(now))
		}
	}
	for k, r := range p.names.all {
		if r.at.After(now.Add(time.Minute)) {
			t.Fatal("3 files: keyword", k.word, "in", r.at.Sub(now))
		}
	}
	var many []filehash.Digest
	for i := range 5000 {
		many = append(many, filehash.Digest{byte(i >> 8), byte(i)})
	}
	targets := newKadPublisher(n, many, nil, now).families[0].targets
	if last := targets[len(targets)-1].due.Sub(now); last < publishSpread*99/100 || last > publishSpread {
		t.Fatal("5,000 files spread over", last)
	}
}

// Review P2, §10.7: a file shared again under another name is signed later
// than its records still out there, also after a restart and after the
// state was lost; only a record that cannot be held joins its keyword's
// group with a shorter expires.
func TestReshareSignsLater(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	routers := kadNetwork(t, ctx, 4)
	n, _ := leafNode(t, ctx, Config{PublishNames: true, PublishPath: t.TempDir() + "/publish"}, routers)
	share := func(content, name string) filehash.Digest {
		file, err := transfer.IndexFile(bytes.NewReader([]byte(content)), int64(len(content)), name)
		if err != nil {
			t.Fatal(err)
		}
		n.Share(file)
		return file.Root()
	}
	defer func(old time.Duration) { publishSpread = old }(publishSpread)
	publishSpread = 0
	root := share("one", "common alpha")
	now := time.Now()
	p := newKadPublisher(n, []filehash.Digest{root}, nil, now)
	p.signFull = time.Time{} // as if this node had never run before
	p.step(ctx)
	key := nameKey{root, "common"}
	first, _ := p.names.get(key)
	if !first.renew || first.expires.Before(now.Add(keywordExpiry-time.Second)) {
		t.Fatal("not stored for 7 days", first)
	}
	// Another file of the keyword comes due in 3 days: the group.
	group := func(p *kadPublisher) time.Time {
		at := now.Add(3 * 24 * time.Hour)
		p.names.set(nameKey{filehash.Digest{9}, "common"}, nameRecord{at: at, renew: true})
		return p.keywordExpires("common", map[nameKey]bool{key: true}, now)
	}
	sign := func(p *kadPublisher, k nameKey) time.Time { return p.signExpires(k, group(p), now) }
	other := nameKey{filehash.Digest{8}, "common"}
	if got := sign(p, other); !got.Equal(now.Add(3*24*time.Hour + keywordRenewal)) {
		t.Fatal("a new record does not join the group:", got.Sub(now))
	}
	// Removed, then shared again under another name.
	p.share(shareChange{root: root}, now)
	if share("one", "common beta") != root {
		t.Fatal("root")
	}
	check := func(what string, p *kadPublisher) {
		t.Helper()
		r, ok := p.names.get(key)
		if !ok || r.at.After(time.Now()) {
			t.Fatal(what, "not due at once", ok, r.at.Sub(now))
		}
		if got := sign(p, key); got.Unix() <= first.expires.Unix() {
			t.Fatalf("%s: signed to end %v before the record held", what, first.expires.Sub(got))
		}
	}
	p.dirty = true
	p.save() // while unshared: the state remembers the record all the same
	p.share(shareChange{root: root, add: true}, now)
	check("shared again", p)
	check("after a restart", newKadPublisher(n, []filehash.Digest{root}, nil, now))
	// Renamed while the node was down: the saved time is of the old name.
	n.config.PublishPath += "2"
	p = newKadPublisher(n, []filehash.Digest{root}, nil, now)
	p.names.set(key, nameRecord{at: first.at, renew: true, expires: first.expires})
	p.dirty = true
	p.save()
	share("one", "common gamma")
	check("renamed over a restart", newKadPublisher(n, []filehash.Digest{root}, nil, now))
	// No state at all: whatever is out there is not known.
	n.config.PublishPath += "3"
	if got := sign(newKadPublisher(n, []filehash.Digest{root}, nil, now), key); !got.Equal(now.Add(keywordExpiry)) {
		t.Fatal("state lost: signed for", got.Sub(now))
	}

	// Over the network: the new name replaces the old one at the nodes.
	p = newKadPublisher(n, []filehash.Digest{root}, nil, time.Now())
	p.signFull = time.Time{}
	p.names.set(nameKey{filehash.Digest{9}, "common"}, nameRecord{at: now.Add(3 * 24 * time.Hour), renew: true})
	r, _ := p.names.get(key)
	r.expires = first.expires
	p.names.set(key, r)
	p.step(ctx)
	client, _ := leafNode(t, ctx, Config{}, routers[:1])
	hits, err := client.Search(ctx, "common")
	if err != nil || len(hits) != 1 || hits[0].Name != "common gamma" {
		t.Fatal("old name kept", hits, err)
	}
}

// Review P2: records no longer renewed are remembered up to a bound; past
// it every record not known gets the full 7 days until all have ended.
func TestGoneRecordsBounded(t *testing.T) {
	now := time.Now()
	p := &kadPublisher{names: newNameSet(), gone: make(map[nameKey]time.Time)}
	key := func(i int) nameKey { return nameKey{filehash.Digest{byte(i), byte(i >> 8), byte(i >> 16)}, "w"} }
	for i := range maxGone {
		p.forget(key(i), now.Add(time.Hour), now)
	}
	group := now.Add(48 * time.Hour)
	if got := p.signExpires(key(maxGone+1), group, now); !got.Equal(group) {
		t.Fatal("below the bound", got.Sub(now))
	}
	p.forget(key(maxGone), now.Add(time.Hour), now)
	if len(p.gone) != 1 {
		t.Fatal(len(p.gone), "remembered")
	}
	if got := p.signExpires(key(3), group, now); !got.Equal(now.Add(keywordExpiry)) {
		t.Fatal("past the bound", got.Sub(now))
	}
	if got := p.signExpires(key(3), now.Add(8*24*time.Hour), now.Add(keywordExpiry)); !got.Equal(now.Add(8 * 24 * time.Hour)) {
		t.Fatal("after all ended", got.Sub(now))
	}
}
