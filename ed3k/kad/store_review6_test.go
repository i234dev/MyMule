package kad

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// fillKeyword puts count keyword records of distinct hosts into target, as
// putSigned would hold them, without signatures.
func fillKeyword(s *recordStore, target recordTarget, count int, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.sets[target]); i < count; i++ {
		var key recordKey
		key.pub[0], key.pub[1], key.pub[2] = byte(i), byte(i>>8), byte(i>>16)
		key.root = key.pub
		g := groups(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}))
		name := fmt.Sprintf("Some Movie Title Part %d Ünïcödé Director's Cut 1080p x264 AAC-GROUP %d.mkv", i, i*7)
		s.add(target, key, storedRecord{pub: key.pub, root: key.root, host: g.host, site: g.site, block: g.block,
			expires: now.Add(time.Hour), stored: now, signed: &wire.Signed{Body: []byte("x")},
			file: &wire.FileInfo{Name: name, Size: 1}})
	}
}

// Internal review 6, kad 1: a search over a large target splits no names
// and ranks only its matches, keeping the lowest offset+101: one pass over
// 32,000 records costs less than splitting a few tenths of their names, where it
// split and ranked every one before.
func TestSearchCostBounded(t *testing.T) {
	n := NewNode(Config{MaxRecords: 65536})
	now := time.Now()
	target := recordTarget{KeywordTarget("movie", 0), wire.Kind_KEYWORD}
	const records = 32000
	fillKeyword(&n.records, target, records, now)
	names := make([]string, records/10)
	for i := range names {
		names[i] = n.records.sets[target][recordKey{pub: [32]byte{byte(i), byte(i >> 8)}, root: [32]byte{byte(i), byte(i >> 8)}}].file.Name
	}
	fastest := func(f func()) time.Duration {
		best := time.Hour
		for range 5 {
			start := time.Now()
			f()
			best = min(best, time.Since(start))
		}
		return best
	}
	split := fastest(func() {
		for _, name := range names {
			Words(name)
		}
	})
	for _, q := range []*wire.Query{{}, {All: []string{"nomatch"}}, {Offset: 4900}} {
		cost := fastest(func() { n.records.search(target, q, new(wire.KadAnswer), now) })
		// Splitting them all, as before, would cost ten times split; the margin
		// is for busy machines.
		if cost >= 3*split {
			t.Errorf("search %v over %d records took %v, splitting %d names %v", q, records, cost, len(names), split)
		}
	}
}

// Internal review 6, kad 1: pages come in rank order, each record once,
// with more set while records remain; no page beyond maxPaged.
func TestSearchPages(t *testing.T) {
	n := NewNode(Config{MaxRecords: 65536})
	now := time.Now()
	target := recordTarget{KeywordTarget("movie", 0), wire.Kind_KEYWORD}
	fillKeyword(&n.records, target, 450, now)
	var all [][]byte
	for offset := uint32(0); ; offset += 100 {
		a := new(wire.KadAnswer)
		n.records.search(target, &wire.Query{Offset: offset}, a, now)
		for _, f := range a.Files {
			all = append(all, a.Keys[f.Key])
		}
		if !a.More {
			break
		}
	}
	if len(all) != 450 {
		t.Fatal("paged", len(all))
	}
	ranks := make([][32]byte, len(all))
	for i, pub := range all {
		ranks[i] = pageRank(wire.Kind_KEYWORD, recordKey{[32]byte(pub), [32]byte(pub)}, &n.records.secret)
	}
	if !slices.IsSortedFunc(ranks, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) }) {
		t.Fatal("pages out of rank order")
	}
	slices.SortFunc(all, bytes.Compare)
	if len(slices.CompactFunc(all, bytes.Equal)) != 450 {
		t.Fatal("a record paged twice")
	}
	fillKeyword(&n.records, target, maxPaged+200, now)
	a := new(wire.KadAnswer)
	n.records.search(target, &wire.Query{Offset: maxPaged - 100}, a, now)
	if len(a.Files) != 100 || a.More {
		t.Fatal("last page:", len(a.Files), a.More)
	}
	a = new(wire.KadAnswer)
	n.records.search(target, &wire.Query{Offset: maxPaged}, a, now)
	if len(a.Files) != 0 {
		t.Fatal("a page beyond maxPaged")
	}
}

// §10.3 Paging: after the secret is replaced, a target pages in the old
// order until moved, whole, pageMoves records per search, the ranks taken
// without the store's lock; the next secret waits until all have moved.
func TestSearchSecretMovesTargets(t *testing.T) {
	n := NewNode(Config{MaxRecords: 65536})
	now := time.Now()
	s := &n.records
	targets := []recordTarget{{KeywordTarget("one", 0), wire.Kind_KEYWORD}, {KeywordTarget("two", 0), wire.Kind_KEYWORD}}
	for _, target := range targets {
		fillKeyword(s, target, pageMoves, now)
	}
	consistent := func() {
		t.Helper()
		s.mu.RLock()
		defer s.mu.RUnlock()
		for target, set := range s.sets {
			slot, secret := s.pageSlot(target), &s.secret
			if slot != s.gen&1 {
				secret = &s.prior
			}
			for key, r := range set {
				if r.pages[slot] != pageRank(target.kind, key, secret) {
					t.Fatal("a target paged by two secrets")
				}
			}
		}
	}
	first := s.secret
	n.records.search(targets[0], &wire.Query{}, new(wire.KadAnswer), now)
	if s.secret != first || s.moving {
		t.Fatal("the first search replaced the secret")
	}
	s.rotate = now
	n.records.search(targets[0], &wire.Query{}, new(wire.KadAnswer), now)
	if s.secret == first || !s.moving || len(s.moved) != 1 {
		t.Fatal("moved after one search:", len(s.moved), s.moving)
	}
	consistent()
	// A record stored meanwhile into a target not yet moved gets both ranks.
	fillKeyword(s, targets[0], pageMoves+1, now)
	fillKeyword(s, targets[1], pageMoves+1, now)
	consistent()
	s.rotate = now
	s.rotateSecret(now)
	if s.gen != 1 {
		t.Fatal("a new secret before all targets moved")
	}
	for s.moving {
		n.records.search(targets[0], &wire.Query{}, new(wire.KadAnswer), now)
	}
	consistent()
	s.rotateSecret(now)
	if s.gen != 2 || !s.moving {
		t.Fatal("no new secret after all targets moved")
	}
}

// Internal review 6, kad 1: searches flooding one large target do not keep
// an unrelated Store waiting: they hold the store for reading, each briefly.
func TestSearchesDoNotStarveStore(t *testing.T) {
	n := NewNode(Config{MaxRecords: 65536})
	now := time.Now()
	target := recordTarget{KeywordTarget("movie", 0), wire.Kind_KEYWORD}
	fillKeyword(&n.records, target, 32000, now)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	// One searcher per spare processor: more would starve the Store of
	// processor time, not of the lock.
	for range max(1, runtime.GOMAXPROCS(0)-1) {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				n.records.search(target, &wire.Query{}, new(wire.KadAnswer), now)
			}
		})
	}
	time.Sleep(20 * time.Millisecond)
	var worst time.Duration
	for i := range 20 {
		p := &wire.Peer{Id: []byte{byte(i), 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, Ep4: []byte{9, 9, 9, byte(i), 1, 1}}
		start := time.Now()
		if r := n.records.putSource(recordTarget{ID{byte(i)}, wire.Kind_SOURCE}, p, "", netip.AddrFrom4([4]byte{9, 9, 9, byte(i)}), now); r != wire.StoreResult_STORED {
			t.Error(r)
		}
		worst = max(worst, time.Since(start))
	}
	close(stop)
	wg.Wait()
	start := time.Now()
	n.records.search(target, &wire.Query{}, new(wire.KadAnswer), now)
	alone := time.Since(start)
	// A Store waits for the searches already running, not for every one
	// started meanwhile.
	if worst > 20*alone+20*time.Millisecond {
		t.Fatalf("a Store waited %v; one search takes %v", worst, alone)
	}
}

// §10.3, internal review 6, kad 1: searches per address and kind are
// bounded; beyond, Error{BUSY} with retry_after.
func TestSearchRate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dialed, node, peer := routerSession(t, ctx, true)
	target := KeywordTarget("example", 0)
	request := &wire.KadRequest{Target: target[:], Kind: wire.Kind_KEYWORD, Search: &wire.Query{}}
	if err := dialed.Request(ctx, request, new(wire.KadAnswer), true); err != nil {
		t.Fatal("first search:", err)
	}
	ahead := time.Now().Add(time.Minute) // drained ahead, so it does not refill meanwhile
	for node.searches.allow(peer, wire.Kind_KEYWORD, ahead) {
	}
	err := dialed.Request(ctx, request, new(wire.KadAnswer), true)
	var remote *protocol.RemoteError
	if !errors.As(err, &remote) || remote.Code != wire.Error_BUSY || remote.RetryAfter < time.Second {
		t.Fatal("search over the rate:", err)
	}
	other := &wire.KadRequest{Target: target[:], Kind: wire.Kind_NOTE, Search: &wire.Query{}}
	if err := dialed.Request(ctx, other, new(wire.KadAnswer), true); err != nil {
		t.Fatal("another kind refused:", err)
	}
}

// Internal review 6, kad low: a SOURCE Store takes at most 257 targets, the
// main one and 256 of also (internal review 7, M2).
func TestSourceStoreTargets(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dialed, _, _ := routerSession(t, ctx, true)
	target := ID{1}
	also := make([]byte, 16*300)
	for i := range 300 {
		also[16*i] = byte(i)
		also[16*i+1] = byte(i >> 8)
	}
	answer := new(wire.KadAnswer)
	store := &wire.Store{Source: &wire.Peer{Ep4: []byte{1, 2, 3, 4, 0, 12}}, Also: also}
	if err := dialed.Request(ctx, &wire.KadRequest{Target: target[:], Kind: wire.Kind_SOURCE, Store: store}, answer, true); err != nil {
		t.Fatal(err)
	}
	if len(answer.Results) != 301 {
		t.Fatal("results", len(answer.Results))
	}
	for i, r := range answer.Results {
		if i <= 256 && r == wire.StoreResult_REJECTED || i > 256 && r != wire.StoreResult_REJECTED {
			t.Fatal("target", i, r)
		}
	}
}

// Internal review 6, kad 1: expired records are dropped from a queue by
// expiry, not by a walk over the target on every request; a renewed
// record stays until its own end.
func TestRecordsExpireInOrder(t *testing.T) {
	n := NewNode(Config{})
	now := time.Now().Truncate(time.Second)
	s := &n.records
	target := recordTarget{ID{1}, wire.Kind_SOURCE}
	peer := func(i byte) *wire.Peer {
		return &wire.Peer{Id: []byte{i, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, Ep4: []byte{9, 9, 9, i, 1, 1}}
	}
	for i := range byte(3) {
		if r := s.putSource(target, peer(i), "", netip.AddrFrom4([4]byte{9, 9, 9, i}), now.Add(time.Duration(i)*time.Hour)); r != wire.StoreResult_STORED {
			t.Fatal(r)
		}
	}
	// Renew the first an hour later: it ends after the second.
	s.putSource(target, peer(0), "", netip.AddrFrom4([4]byte{9, 9, 9, 0}), now.Add(90*time.Minute))
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, step := range []struct {
		at   time.Duration
		held int
	}{{5 * time.Hour, 3}, {6 * time.Hour, 2}, {6*time.Hour + 30*time.Minute, 1}, {7 * time.Hour, 0}} {
		if got := len(s.set(target, now.Add(step.at))); got != step.held || s.count != step.held {
			t.Fatal("at", step.at, "held", got, s.count, "want", step.held)
		}
	}
}
