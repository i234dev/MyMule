package node

import (
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/filehash"
	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transfer"
	"mymule/ed3k/transport"
)

func sourcesAt(t *testing.T, n *Node, index kad.Contact, root filehash.Digest) int {
	t.Helper()
	a, err := n.index(t.Context(), index, &wire.KadRequest{Kind: wire.Kind_SOURCE, Target: root[:16], Search: &wire.Query{}})
	if err != nil {
		t.Fatal(err)
	}
	return len(a.Sources)
}

// Review K13: records go to one index node of the list, not to every one.
func TestAnnounceAtOneIndex(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, first := testNode(t, true)
	_, second := testNode(t, true)
	sender, _ := testNode(t, false)
	client, _ := testNode(t, false)
	sender.config.Indexes = []kad.Contact{first, second}
	root := filehash.Digest{3}
	if err := sender.Announce(ctx, root); err != nil {
		t.Fatal(err)
	}
	if sourcesAt(t, client, first, root) != 1 || sourcesAt(t, client, second, root) != 0 {
		t.Fatal("source not stored at exactly one index node")
	}
}

// Review K4: SOURCE records are held while every family is proven closed
// and no relay is held.
func TestUnreachableSourceHeld(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, index := testNode(t, true)
	sender, _ := testNode(t, false)
	client, _ := testNode(t, false)
	sender.config.Indexes = []kad.Contact{index}
	defer func(old func(*Node, bool, time.Time) (bool, bool)) { familyStatus = old }(familyStatus)
	closed := true
	familyStatus = func(_ *Node, v6 bool, _ time.Time) (bool, bool) { return !v6, closed }
	root := filehash.Digest{4}
	if err := sender.Announce(ctx, root); !errors.Is(err, ErrSourceHeld) || sourcesAt(t, client, index, root) != 0 {
		t.Fatal("unreachable source stored", err)
	}
	closed = false
	if err := sender.Announce(ctx, root); err != nil || sourcesAt(t, client, index, root) != 1 {
		t.Fatal("reachable source not stored", err)
	}
}

// Review K5: first re-store at once, then 10 min doubling up to 4 h, back to
// 10 min after 4 h without a change; a change in the wait is deferred.
func TestRestoreSchedule(t *testing.T) {
	var s restoreSchedule
	t0 := time.Now()
	s.change(t0)
	if !s.ready(t0) {
		t.Fatal("first re-store not at once")
	}
	s.done(t0)
	var waits []time.Duration
	at := t0
	for range 6 {
		s.change(at.Add(time.Second))
		next := s.next
		if s.ready(next.Add(-time.Second)) || !s.ready(next) {
			t.Fatal("change not deferred to the end of the wait")
		}
		waits = append(waits, next.Sub(at))
		s.done(next)
		at = next
	}
	want := []time.Duration{10 * time.Minute, 20 * time.Minute, 40 * time.Minute, 80 * time.Minute, 160 * time.Minute, 4 * time.Hour}
	if !slices.Equal(waits, want) {
		t.Fatal(waits)
	}
	s.change(at.Add(5 * time.Hour))
	if !s.ready(at.Add(5*time.Hour)) || s.wait != restoreMin {
		t.Fatal("not reset after 4 h without a change")
	}
}

// Review K14: the target comes from the longest word, the others go in all.
func TestSearchTerms(t *testing.T) {
	for _, test := range []struct {
		text, target string
		all          []string
	}{
		{"The Big Sleep", "sleep", []string{"the", "big"}},
		{"STRASSE final", "strasse", []string{"final"}},
		{"x of", "of", []string{"x"}},
		{"ab.mkv", "mkv", []string{"ab"}},
	} {
		target, all, ok := searchTerms(test.text)
		if !ok || target != test.target || !slices.Equal(all, test.all) {
			t.Fatalf("%q: %q %v", test.text, target, all)
		}
	}
	if _, _, ok := searchTerms("a b c"); ok {
		t.Fatal("search without a keyword")
	}
}

// Spec 8eddfc0 §10.3: publishers sign 7 days, no date switch.
func TestKeywordExpirySevenDays(t *testing.T) {
	if keywordExpiry != 7*24*time.Hour {
		t.Fatal("keyword lifetime", keywordExpiry)
	}
}

// fakeIndexNode is an index node whose KadAnswer comes from answer; it
// counts the requests it served.
func fakeIndexNode(t *testing.T, answer func(*wire.KadRequest) (proto.Message, error)) (kad.Contact, *atomic.Int32) {
	t.Helper()
	return fakeKadNode(t, &wire.Hello{Caps: 4}, true, answer)
}

// fakeKadNode is a node with the given Hello whose KadAnswer comes from
// answer; it counts the requests it served.
func fakeKadNode(t *testing.T, hello *wire.Hello, index bool, answer func(*wire.KadRequest) (proto.Message, error)) (kad.Contact, *atomic.Int32) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	tr, err := transport.NewTransport(pc, key, transport.Config{NetworkName: "runtime-test", Index: index})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	listener, err := protocol.Listen(tr, hello)
	if err != nil {
		t.Fatal(err)
	}
	served := new(atomic.Int32)
	go func() {
		for {
			s, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			go s.Serve(ctx, func(_ context.Context, f protocol.Frame) (proto.Message, error) {
				r := new(wire.KadRequest)
				if err := f.Decode(r); err != nil {
					return nil, err
				}
				served.Add(1)
				return answer(r)
			}, nil)
		}
	}()
	ep, _ := endpoint.UDP(pc.LocalAddr())
	return kad.Contact{ID: key.NodeID(), Endpoint: ep}, served
}

// Review K21: a keyword answered other than STORED does not fail the whole
// file; a BUSY result is retried after 10 min, a refusal at the next
// refresh.
func TestPublishNameResults(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	results := map[kad.ID]wire.StoreResult{kad.KeywordTarget("alpha", 0): wire.StoreResult_REJECTED, kad.KeywordTarget("bravo", 0): wire.StoreResult_BUSY}
	index, _ := fakeIndexNode(t, func(r *wire.KadRequest) (proto.Message, error) {
		return &wire.KadAnswer{Responsible: true, Results: []wire.StoreResult{results[kad.ID(r.Target)]}}, nil
	})
	sender, _ := testNode(t, false)
	sender.config.Indexes = []kad.Contact{index}
	file, err := transfer.IndexFile(bytes.NewReader([]byte("abcd")), 4, "alpha bravo charlie.txt")
	if err != nil {
		t.Fatal(err)
	}
	sender.Share(file)
	if err := sender.PublishName(ctx, file.Root()); err != nil {
		t.Fatal("a declined keyword failed the file:", err)
	}
	now := time.Now()
	next, err := sender.publishNames(ctx, file.Root(), func(string) bool { return true })
	if err != nil || len(next) != 3 {
		t.Fatal(next, err)
	}
	if d := next["bravo"]; d.renew || d.at.Sub(now) < 9*time.Minute || d.at.Sub(now) > 11*time.Minute {
		t.Fatal("BUSY retry", d)
	}
	for _, word := range []string{"alpha", "charlie"} {
		if d := next[word]; !d.renew || d.at.Sub(now) < 20*time.Hour {
			t.Fatal(word, d)
		}
	}
}

// §10.8 Publisher: a SOURCE record answered BUSY is offered again after
// 10 min, not at the next round 4 h later.
func TestSourceBusyRetriedSoon(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	index, _ := fakeIndexNode(t, func(*wire.KadRequest) (proto.Message, error) {
		return &wire.KadAnswer{Responsible: true, Results: []wire.StoreResult{wire.StoreResult_BUSY}}, nil
	})
	sender, _ := testNode(t, false)
	sender.config.Indexes = []kad.Contact{index}
	file, err := transfer.IndexFile(bytes.NewReader([]byte("abcd")), 4, "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	sender.Share(file)
	st := &advertiseState{names: make(map[filehash.Digest]map[string]nameDue), busy: make(map[filehash.Digest]time.Time)}
	before := time.Now()
	sender.advertiseRound(ctx, []filehash.Digest{file.Root()}, st, func(err error) { t.Error(err) }, before.Add(advertiseInterval), false)
	if at := st.busy[file.Root()]; at.Before(before.Add(restoreMin)) || st.retryDue(at.Add(-time.Second)) || !st.retryDue(at) {
		t.Fatal("retry of a BUSY SOURCE record:", at.Sub(before))
	}
}

// Review K17: an index node answering Error{BUSY} stays in use and is
// asked once, not once per listed index node.
func TestIndexBusyAskedOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	busy := func(*wire.KadRequest) (proto.Message, error) {
		return nil, &protocol.RemoteError{Code: wire.Error_BUSY}
	}
	first, served := fakeIndexNode(t, busy)
	second, other := fakeIndexNode(t, busy)
	client, _ := testNode(t, false)
	client.config.Indexes = []kad.Contact{first, second}
	root := filehash.Digest{5}
	_, c, err := client.indexRequest(ctx, &wire.KadRequest{Kind: wire.Kind_SOURCE, Target: root[:16], Search: &wire.Query{}})
	var remote *protocol.RemoteError
	if !errors.As(err, &remote) || c != first || served.Load() != 1 || other.Load() != 0 {
		t.Fatal(err, served.Load(), other.Load())
	}
}

// Review K18: a renewal falling due before the next round is taken by this
// one, so a 24 h record stored at a round is renewed 4 h later at most.
func TestRenewalBeforeNextRound(t *testing.T) {
	now := time.Now()
	root := filehash.Digest{1}
	st := &advertiseState{names: map[filehash.Digest]map[string]nameDue{root: {
		"word":  {at: now.Add(22 * time.Hour), renew: true},
		"retry": {at: now.Add(time.Minute)},
	}}}
	round := now.Add(20 * time.Hour)
	if !st.nameDue(root, "word", round, round.Add(advertiseInterval)) {
		t.Fatal("renewal left for a round past its time")
	}
	if st.nameDue(root, "word", now, now.Add(advertiseInterval)) {
		t.Fatal("renewal taken a round early")
	}
	if st.nameDue(root, "retry", now, now.Add(advertiseInterval)) || !st.nameDue(root, "retry", now.Add(time.Minute), now) {
		t.Fatal("retry time")
	}
	if !st.nameDue(root, "new", now, now) {
		t.Fatal("unpublished word not due")
	}
}

// Review K13: a SOURCE search asks the index node in use and at most 3
// further listed ones (§11 What a searcher sees).
func TestSourceSearchIndexLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, _ := testNode(t, false)
	var counts []*atomic.Int32
	for range 6 {
		c, served := fakeIndexNode(t, func(*wire.KadRequest) (proto.Message, error) { return &wire.KadAnswer{Responsible: true}, nil })
		client.config.Indexes = append(client.config.Indexes, c)
		counts = append(counts, served)
	}
	if _, err := client.Sources(ctx, filehash.Digest{6}); err != nil {
		t.Log(err)
	}
	asked := 0
	for _, served := range counts {
		asked += int(served.Load())
	}
	if counts[0].Load() != 1 || asked != 1+maxExtraIndexes {
		t.Fatal("index nodes asked:", asked)
	}
}

// Review K30: a search pages on with offset counting the records the index
// node sent, those dropped here (bad signature, not matching) included.
func TestSearchOffsetCountsRecordsSent(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var offsets []uint32
	var mu sync.Mutex
	index, _ := fakeIndexNode(t, func(r *wire.KadRequest) (proto.Message, error) {
		mu.Lock()
		offsets = append(offsets, r.Search.GetOffset())
		mu.Unlock()
		if r.Search.GetOffset() == 0 && r.Level == 0 {
			return &wire.KadAnswer{Responsible: true, More: true, Files: []*wire.Signed{{Body: []byte{1}}, {Body: []byte{2}}}}, nil
		}
		return &wire.KadAnswer{Responsible: true}, nil
	})
	client, _ := testNode(t, false)
	client.config.Indexes = []kad.Contact{index}
	client.Search(ctx, "example")
	mu.Lock()
	defer mu.Unlock()
	if len(offsets) != 2 || offsets[1] != 2 {
		t.Fatal("offsets asked", offsets)
	}
}

func TestSourceSearchDeclinedOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, n := fakeIndexNode(t, func(*wire.KadRequest) (proto.Message, error) { return &wire.KadAnswer{Responsible: false}, nil })
	client, _ := testNode(t, false)
	other, m := fakeIndexNode(t, func(*wire.KadRequest) (proto.Message, error) { return &wire.KadAnswer{Responsible: true}, nil })
	client.config.Indexes = []kad.Contact{c, other, other}
	_, errs := client.indexSources(ctx, filehash.Digest{5})
	if n.Load() != 1 || m.Load() != 1 || len(errs) != 1 || !errors.Is(errs[0], kad.ErrIndexNotResponsible) {
		t.Fatalf("requests %d and %d, errors %v", n.Load(), m.Load(), errs)
	}
}

func TestLocalBudgetKeepsIndex(t *testing.T) {
	if unreachableIndex(protocol.ErrBodyBudget) {
		t.Fatal("local refusal triggered failover")
	}
}

func TestNextWord(t *testing.T) {
	for _, c := range []struct {
		word   string
		others []string
		next   string
		rest   []string
	}{
		{"regular", []string{"ubuntu"}, "ubuntu", []string{"regular"}},
		{"embedded", []string{"c", "gnu", "tools"}, "tools", []string{"embedded", "c", "gnu"}},
		{"linux", []string{"c"}, "", []string{"linux", "c"}},
		{"linux", nil, "", []string{"linux"}},
	} {
		if next, rest := nextWord(c.word, c.others); next != c.next || !slices.Equal(rest, c.rest) {
			t.Errorf("%s %v: %q %v", c.word, c.others, next, rest)
		}
	}
}
