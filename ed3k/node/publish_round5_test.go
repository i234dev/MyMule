package node

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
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

// Review router d, §10.4 step 4: a batched target is stored with 4 STORED,
// or when every member that did not store it answered REJECTED or OLDER; a
// silent member refused nothing. Short only by BUSY keeps the deadline.
func TestJudgeBatch(t *testing.T) {
	for _, test := range []struct {
		name         string
		set, further tally
		want         batchVerdict
	}{
		{"4 stored", tally{stored: 4, busy: 4}, tally{}, batchStored},
		{"2 stored, 2 further", tally{stored: 2, declined: 6}, tally{stored: 2}, batchStored},
		{"others refused", tally{stored: 1, refused: 7}, tally{}, batchStored},
		{"all refused", tally{refused: 8}, tally{}, batchStored},
		{"1 stored 1 rejected 6 silent", tally{stored: 1, refused: 1}, tally{}, batchOwnLook},
		{"no answer", tally{}, tally{}, batchOwnLook},
		{"busy", tally{stored: 2, refused: 1, busy: 5}, tally{}, batchBusy},
		{"busy and silent", tally{busy: 1}, tally{}, batchOwnLook},
		{"declined", tally{stored: 1, declined: 7}, tally{stored: 1}, batchOwnLook},
		{"far", tally{stored: 3, far: 5}, tally{}, batchOwnLook},
		{"full", tally{stored: 3, full: 5}, tally{}, batchOwnLook},
	} {
		if got := judgeBatch(8, test.set, test.further); got != test.want {
			t.Errorf("%s: %v, want %v", test.name, got, test.want)
		}
	}
}

func answerWith(results ...wire.StoreResult) kad.Result {
	return kad.Result{Answer: &wire.KadAnswer{Responsible: true, Results: results}}
}

// Review router 7, §10.4 Declined stores: further nodes the walk asked that
// answered STORED count first, up to 4 with the newly asked; a FAR from a
// further node is ignored, not counted as an answer.
func TestFurtherTally(t *testing.T) {
	var walked []kad.Result
	for range 6 {
		walked = append(walked, answerWith(wire.StoreResult_STORED, wire.StoreResult_DECLINED))
	}
	round := furtherResult{walked: walked, asked: []kad.Result{answerWith(wire.StoreResult_STORED, wire.StoreResult_FAR)}}
	if got := round.tally(0); got.stored != maxFurther {
		t.Fatal("STORED of further nodes not capped at 4:", got)
	}
	got := round.tally(1)
	if got.far != 0 || got.declined != 0 || got.counted() != 0 {
		t.Fatal("FAR or walked DECLINED counted:", got)
	}
	if sourceSucceeded(tally{declined: 2}, got) {
		t.Fatal("a FAR from a further node made a store succeed")
	}
}

// Review router 7: only the remaining count of further nodes is newly
// asked, closest first, once each.
func TestFurtherAsksRemaining(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	n, _ := testNode(t, false)
	var unqueried []kad.Contact
	var served []*atomic.Int32
	for range 5 {
		c, count := fakeKadNode(t, &wire.Hello{Caps: 1, Nat: 1}, false, func(*wire.KadRequest) (proto.Message, error) {
			return &wire.KadAnswer{Responsible: true}, nil
		})
		unqueried = append(unqueried, c)
		served = append(served, count)
	}
	set := kad.LookupResult{
		Further:   []kad.Result{answerWith(wire.StoreResult_STORED), answerWith(wire.StoreResult_DECLINED), answerWith(wire.StoreResult_STORED)},
		Unqueried: unqueried,
	}
	target := kad.ID{1}
	request := &wire.KadRequest{Kind: wire.Kind_SOURCE, Target: target[:], Store: &wire.Store{Source: &wire.Peer{}}}
	round := n.further(ctx, set, request, []int{0})
	if got := round.tally(0); got.stored != maxFurther || len(round.asked) != 2 {
		t.Fatal("further round", got, len(round.asked))
	}
	for i, count := range served {
		if want := int32(min(1, max(0, 2-i))); count.Load() != want {
			t.Fatalf("unqueried %d asked %d times, want %d", i, count.Load(), want)
		}
	}
}

// Review router: a batch is judged on the members' scripted answers, sent to
// all of them at once.
func TestBatchScripted(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	ids := map[string]kad.ID{"primary": {0x10}, "x": {0x11}, "z": {0x12}, "w": {0x13}, "q": {0x14}, "y": {0x15}}
	var silent atomic.Bool
	var members []kad.Contact
	for i := range 8 {
		c, _ := fakeKadNode(t, &wire.Hello{Caps: 1, Nat: 1}, false, func(r *wire.KadRequest) (proto.Message, error) {
			if silent.Load() && i >= 2 {
				return nil, &protocol.RemoteError{Code: wire.Error_BUSY}
			}
			results := []wire.StoreResult{wire.StoreResult_STORED}
			for at := 0; at+16 <= len(r.GetStore().GetAlso()); at += 16 {
				result := wire.StoreResult_STORED
				switch kad.ID(r.Store.Also[at : at+16]) {
				case ids["z"]:
					result = wire.StoreResult_REJECTED
				case ids["w"]:
					result = wire.StoreResult_BUSY
				case ids["q"]:
					if i >= 3 {
						result = wire.StoreResult_FULL
					}
				case ids["y"]:
					if i == 1 {
						result = wire.StoreResult_REJECTED
					}
				}
				results = append(results, result)
			}
			return &wire.KadAnswer{Responsible: true, Results: results}, nil
		})
		members = append(members, c)
	}
	n, _ := testNode(t, false)
	p := newKadPublisher(n, nil, nil, time.Now())
	fam := p.families[0]
	targets := make(map[string]*sourceTarget)
	later := time.Now().Add(time.Hour)
	for _, name := range []string{"primary", "x", "z", "w", "q", "y"} {
		targets[name] = &sourceTarget{id: ids[name], due: later}
		fam.targets = append(fam.targets, targets[name])
	}
	var set kad.LookupResult
	for _, c := range members {
		set.Closest = append(set.Closest, kad.Result{Contact: c, Answer: &wire.KadAnswer{Responsible: true}})
	}
	p.batch(ctx, fam, targets["primary"], []*sourceTarget{targets["x"], targets["z"], targets["w"], targets["q"]}, set)
	switch {
	case targets["x"].stored.IsZero():
		t.Fatal("8 STORED: not stored")
	case targets["z"].stored.IsZero():
		t.Fatal("every member REJECTED: not stored")
	case !targets["w"].stored.IsZero() || targets["w"].own || !targets["w"].due.Equal(later):
		t.Fatal("BUSY: deadline not kept")
	case !targets["q"].own || targets["q"].due.After(time.Now()):
		t.Fatal("3 STORED, 5 FULL: no own lookup")
	}
	silent.Store(true)
	p.batch(ctx, fam, targets["primary"], []*sourceTarget{targets["y"]}, set)
	if y := targets["y"]; !y.own || !y.stored.IsZero() {
		t.Fatal("1 STORED, 1 REJECTED, 6 silent: no own lookup")
	}
	for _, target := range targets {
		if target.busy {
			t.Fatal("batch target left busy")
		}
	}
}

// §10.4 Own address changed: a re-store batches targets stored less than
// 2 h ago too; otherwise they stay out of a batch (step 3).
func TestPickBatchRestore(t *testing.T) {
	n, _ := testNode(t, false)
	var roots []filehash.Digest
	for i := range 3 {
		file, err := transfer.IndexFile(bytes.NewReader([]byte{byte(i), 7}), 2, fmt.Sprintf("b%d", i))
		if err != nil {
			t.Fatal(err)
		}
		n.Share(file)
		roots = append(roots, file.Root())
	}
	now := time.Now()
	p := newKadPublisher(n, roots, nil, now)
	fam := p.families[0]
	primary := fam.targets[0]
	var far kad.ID
	for i := range far {
		far[i] = ^primary.id[i]
	}
	set := kad.LookupResult{Closest: []kad.Result{{Contact: kad.Contact{ID: far, Endpoint: netip.MustParseAddrPort("127.0.0.1:9")}}}}
	fresh, restored := fam.targets[1], fam.targets[2]
	fresh.stored = now.Add(-time.Minute)
	restored.stored, restored.restore = now.Add(-time.Minute), true
	p.mu.Lock()
	batch := p.pickBatch(fam, primary, set, now)
	p.mu.Unlock()
	if len(batch) != 1 || batch[0] != restored || !restored.busy || fresh.busy {
		t.Fatal("batch", batch)
	}
}

// Review router 2, §10.5: the records of one keyword share their first
// deadline and go out in one Store; a record of a new file is signed to
// come due with the others when they are at least 22 h away.
func TestKeywordGroupsPerWord(t *testing.T) {
	n, _ := testNode(t, false)
	n.config.PublishNames = true
	var roots []filehash.Digest
	for i := range 40 {
		content := fmt.Sprintf("content %d", i)
		file, err := transfer.IndexFile(bytes.NewReader([]byte(content)), int64(len(content)), fmt.Sprintf("common word%03d.bin", i))
		if err != nil {
			t.Fatal(err)
		}
		n.Share(file)
		roots = append(roots, file.Root())
	}
	now := time.Now()
	p := newKadPublisher(n, roots, nil, now)
	var first time.Time
	count := 0
	for k, r := range p.names.all {
		at := r.at
		if k.word != "common" {
			continue
		}
		if first.IsZero() {
			first = at
		}
		if !at.Equal(first) {
			t.Fatal("records of one keyword with different first deadlines", at.Sub(first))
		}
		count++
	}
	p.names.flush()
	word, keys := p.nextWord(first)
	if count != 40 || word != "common" && len(keys) != 1 {
		t.Fatal(count, word, len(keys))
	}
	if word == "common" && len(keys) != 40 {
		t.Fatal("one Store took", len(keys), "of 40")
	}
	// Renewals of a keyword due within 2 h go together.
	for i, root := range roots[:10] {
		p.names.set(nameKey{root, "common"}, nameRecord{at: now.Add(time.Duration(i) * 10 * time.Minute)})
	}
	for _, root := range roots[10:] {
		p.names.set(nameKey{root, "common"}, nameRecord{at: now.Add(3 * 24 * time.Hour)})
	}
	for k := range p.names.all {
		if k.word != "common" {
			p.names.del(k)
		}
	}
	p.names.flush()
	if word, keys := p.nextWord(now); word != "common" || len(keys) != 10 {
		t.Fatal("renewals due within 2 h", word, len(keys))
	}
	taken := map[nameKey]bool{{roots[0], "common"}: true}
	if got := p.keywordExpires("common", taken, now); !got.Equal(now.Add(3*24*time.Hour + keywordRenewal)) {
		t.Fatal("expires not aligned with the keyword's records:", got.Sub(now))
	}
	for _, root := range roots[1:] {
		p.names.set(nameKey{root, "common"}, nameRecord{at: now.Add(10 * time.Hour)})
	}
	if got := p.keywordExpires("common", taken, now); !got.Equal(now.Add(keywordExpiry)) {
		t.Fatal("expires under 24 h to align:", got.Sub(now))
	}
}

// §10.4, §10.8: a keyword record no node counted in one family is offered
// again after 10 min, whatever the other family said.
func TestJudgeKeywordsDualStack(t *testing.T) {
	n := &Node{}
	stored := kad.LookupResult{Closest: []kad.Result{answerWith(wire.StoreResult_STORED, wire.StoreResult_REJECTED, wire.StoreResult_BUSY)}}
	empty := kad.LookupResult{}
	v4 := n.judgeKeywords(t.Context(), stored, nil, 3)
	v6 := n.judgeKeywords(t.Context(), empty, nil, 3)
	if v4[0] || v4[1] || !v4[2] || !v6[0] || !v6[1] || !v6[2] {
		t.Fatal(v4, v6)
	}
}

// Review router 3: jobs of one family run on different regions of the ID
// space, so their batches do not overlap; the earliest due outside a
// running region goes first.
func TestNextSourceRegions(t *testing.T) {
	now := time.Now()
	fam := &sourceFamily{regions: map[byte]int{0x10: 1}, targets: []*sourceTarget{
		{id: kad.ID{0x10, 1}, due: now.Add(-time.Hour)},
		{id: kad.ID{0x20}, due: now.Add(-time.Minute)},
		{id: kad.ID{0x30}, due: now.Add(-2 * time.Minute), busy: true},
		{id: kad.ID{0x40}, due: now.Add(time.Minute)},
	}}
	p := &kadPublisher{}
	if got := p.nextSource(fam, now); got != fam.targets[1] {
		t.Fatal("picked", got)
	}
}

// Review router 5: the state of 20,000 files with 5 keywords each stays
// small, far inside the checkpoint cap, and reads back.
func TestPublishStateCompact(t *testing.T) {
	n, _ := testNode(t, false)
	now := time.Unix(1_800_000_000, 0)
	p := &kadPublisher{n: n, names: newNameSet()}
	for f := range p.families {
		p.families[f] = &sourceFamily{ipv6: f == 1, regions: map[byte]int{}}
	}
	for i := range 20000 {
		var root filehash.Digest
		root[0], root[1], root[2] = byte(i>>16), byte(i>>8), byte(i)
		for _, fam := range p.families {
			fam.targets = append(fam.targets, &sourceTarget{root: root, id: kad.ID(root[:16]), due: now.Add(time.Duration(i) * time.Second), stored: now})
		}
		for w := range 5 {
			p.names.set(nameKey{root, fmt.Sprintf("keyword%d", w)}, nameRecord{at: now.Add(time.Hour)})
		}
	}
	state := p.encode()
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > 5<<20 {
		t.Fatal("state of 20,000 files takes", len(data), "bytes")
	}
	saved, ok := decodePublishState(state)
	if !ok || len(saved) != 20000 {
		t.Fatal("state does not read back")
	}
	var root filehash.Digest
	root[1], root[2] = 0x12, 0x34
	s := saved[root]
	if s == nil || !s.sources[1][1].Equal(now.Add(0x1234*time.Second)) || !s.sources[0][0].Equal(now) || !s.names["keyword3"].Equal(now.Add(time.Hour)) {
		t.Fatal("read back", s)
	}
}

// §10.4 A new file is stored at once: AddShare reaches a running Advertise
// without restarting it, and Advertise writes its state on the way out.
func TestAddShareAtOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	routers := kadNetwork(t, ctx, 6)
	path := filepath.Join(t.TempDir(), "publish.dat")
	publisher, _ := leafNode(t, ctx, Config{PublishPath: path}, routers)
	run, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { publisher.Advertise(run, nil, func(err error) { t.Log(err) }) })
	for {
		publisher.shareMu.Lock()
		watching := len(publisher.shareWatch)
		publisher.shareMu.Unlock()
		if watching > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	file, err := transfer.IndexFile(bytes.NewReader([]byte("added later")), 11, "added later.bin")
	if err != nil {
		t.Fatal(err)
	}
	publisher.AddShare(file)
	client, _ := leafNode(t, ctx, Config{}, routers[:1])
	for {
		sources, _ := client.Sources(ctx, file.Root())
		if len(sources) > 0 && sources[0].ID == publisher.id {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("added file not published")
		}
		time.Sleep(200 * time.Millisecond)
	}
	stop()
	wg.Wait()
	var state publishState
	if err := publisher.publishFile().Load(&state); err != nil {
		t.Fatal("no state written on the way out:", err)
	}
	// The client may see the record before the publisher's job has its
	// other answers; stop() then cancels the job and its store time is not
	// recorded. The file must still be in the state, with a store time or a
	// due time (CI macOS, run 50750630517).
	saved, ok := decodePublishState(state)
	s := saved[file.Root()]
	if !ok || s == nil {
		t.Fatal("added file missing from saved state", saved)
	}
	if s.sources[0][0].IsZero() && s.sources[0][1].IsZero() && s.sources[1][0].IsZero() && s.sources[1][1].IsZero() {
		t.Fatal("added file saved without store or due time", s.sources)
	}
}
