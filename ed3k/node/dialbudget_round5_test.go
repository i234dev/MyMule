package node

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transfer"
)

// Review D1 item 1: false source records alone, all at one host, cost the
// file 2 dials there; Resume then returns at once, handing the kept sources
// and their retry time back, instead of waiting hour after hour.
func TestResumeEndsWithKeptSources(t *testing.T) {
	client, _ := testNode(t, false)
	client.traversal.budget.exemptPrivate = false
	client.traversal.timing.direct = 200 * time.Millisecond
	client.traversal.timing.gather = 100 * time.Millisecond
	victim, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		t.Skip("127.0.0.2 unavailable:", err)
	}
	defer victim.Close()
	vep, err := endpoint.UDP(victim.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	var sources []kad.Contact
	for i := range 5 {
		sources = append(sources, kad.Contact{ID: kad.ID{0xee, byte(i)}, Endpoint: netip.AddrPortFrom(vep.Addr(), vep.Port()+uint16(i))})
	}
	dst, err := os.CreateTemp(t.TempDir(), "dl")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	start := time.Now()
	err = client.Resume(ctx, sources, filehash.Digest{1}, 1000, dst, nil)
	var kept *SourcesKeptError
	if !errors.As(err, &kept) || !errors.Is(err, transfer.ErrIncomplete) {
		t.Fatalf("after %v: %v", time.Since(start), err)
	}
	if kept.Kept != 3 || len(kept.Sources) != 3 || kept.Retry.Before(start.Add(50*time.Minute)) {
		t.Fatalf("%d kept (%d endpoints), retry %v", kept.Kept, len(kept.Sources), kept.Retry)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("Resume took %v", took)
	}
}

// Review D1 item 2, §2.5: refused Punches count at a relay's address also
// on a connection open before, and a relay over its limit by them is not
// asked: 20 false peers naming one connected relay cost it 2 Punches.
func TestDialBudgetConnectedRelayOverLimit(t *testing.T) {
	f := newFakeNet()
	d := f.dialer()
	d.timing.tries = 1
	budget, _ := newTestBudget()
	d.budget, d.scope = budget, fileA
	d.connected = func(kad.Contact) bool { return true }
	f.answer = func(kad.Contact, uint64) ([]netip.AddrPort, error) {
		return nil, &protocol.RemoteError{Code: wire.Error_NOT_FOUND}
	}
	for i := range 20 {
		d.connect(t.Context(), kad.ID{0x99, byte(i)}, nil, []kad.Contact{relA})
	}
	if len(f.punches) != dialFileHost {
		t.Fatalf("%d Punches to the connected relay, limit %d", len(f.punches), dialFileHost)
	}
	// Another file has its own count.
	d.scope = fileB
	d.connect(t.Context(), kad.ID{0x98}, nil, []kad.Contact{relA})
	if len(f.punches) != dialFileHost+1 {
		t.Fatalf("other file's Punch withheld: %d", len(f.punches))
	}
}

// Review D1 item 3, §2.5 "Limit is per file": one file's failed dials
// count only under that file; other files and node dials go on. There is
// no cap per file below the memory backstop (review6 dial low): false
// records over any number of blocks leave a fresh block of the same file
// dialable. Past the backstop, a file holding its even share is kept for
// later, others are still dialled, and nothing is evicted.
func TestDialBudgetCapPerFile(t *testing.T) {
	b, _ := newTestBudget()
	// One attempt per /16 and per host: only the caps can refuse.
	addr := func(file, j int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{byte(20 + j>>8), byte(j), byte(file), 1}), 1)
	}
	begin := func(f, j int) error {
		c, err := b.begin(fileScope(filehash.Digest{byte(f), 1}), addr(f, j), kad.ID{byte(f), byte(j)})
		c.done(false)
		return err
	}
	// The old cap was 512 attempts per file: 1,000 false ones over 1,000
	// blocks no longer hold up an honest source in another block.
	for j := range 1000 {
		if err := begin(0, j); err != nil {
			t.Fatalf("attempt %d refused: %v", j, err)
		}
	}
	if err := begin(0, 1001); err != nil {
		t.Fatal("honest source of a flooded file refused:", err)
	}
	if err := begin(1, 0); err != nil {
		t.Fatal("other file refused:", err)
	}
	if _, err := b.begin(dialScope{}, ap("12.0.0.2:1"), kad.ID{6}); err != nil {
		t.Fatal("node dial refused:", err)
	}

	// Backstop: fill the budget with files; a file holding most of the
	// budget is now over its even share, a new file is not.
	b, clock := newTestBudget()
	const heavy = 250
	for j := range 4000 {
		begin(heavy, j)
	}
	for f := 0; b.total < dialBudgetCap; f++ {
		for j := range 512 {
			begin(f, j)
		}
	}
	if err := begin(heavy, 4100); err == nil {
		t.Fatal("file over its share dialled past the backstop")
	}
	if err := begin(200, 0); err != nil {
		t.Fatal("new file refused at the backstop:", err)
	}
	if _, err := b.begin(dialScope{node: kad.ID{7}}, ap("12.0.0.3:1"), kad.ID{7}); err != nil {
		t.Fatal("node dial refused at the backstop:", err)
	}
	// An address that answered with its node ID lately is dialled past
	// the backstop: it is a node, not a victim of false records.
	known := addr(heavy, 4200)
	b.mu.Lock()
	b.reachedLocked(known, kad.ID{heavy, 0x68}, clock.get())
	b.mu.Unlock()
	if c, err := b.begin(fileScope(filehash.Digest{heavy, 1}), known, kad.ID{heavy, 0x68}); err != nil {
		t.Fatal("answering address refused at the backstop:", err)
	} else {
		c.done(true)
	}
	if b.total > 2*dialBudgetCap || len(b.files[filehash.Digest{heavy, 1}]) != 4000 {
		t.Fatalf("%d attempts; heavy file holds %d", b.total, len(b.files[filehash.Digest{heavy, 1}]))
	}
}

// Review D1 item 6: one holder's failure stands when another holder of
// the shared attempt cancels.
func TestDialBudgetCancelKeepsFailure(t *testing.T) {
	b, _ := newTestBudget()
	ep := ap("198.18.0.1:1")
	a := mustBegin(t, b, fileA, ep, 1)
	c := mustBegin(t, b, fileA, ep, 1)
	a.done(false)
	c.cancel()
	if got := b.counted(); len(got) != 1 || got[0].pending {
		t.Fatalf("%d attempts counted after a failure and a cancel", len(got))
	}
	// Cancelled by every holder, none failed: not counted.
	c1 := mustBegin(t, b, fileB, ep, 2)
	c2 := mustBegin(t, b, fileB, ep, 2)
	c1.cancel()
	c2.cancel()
	if got := b.counted(); len(got) != 1 {
		t.Fatalf("%d attempts counted after two cancels", len(got))
	}
}

// Review D1 item 8: the retry time is when every exceeded limit has room,
// not when the first counted attempt in one of them ends.
func TestDialBudgetWakeWhenAllClear(t *testing.T) {
	b, clock := newTestBudget()
	t0 := clock.get()
	mustBegin(t, b, fileA, ap("198.18.0.2:1"), 1).done(false) // site ends t0+1h
	clock.add(10 * time.Minute)
	mustBegin(t, b, fileA, ap("198.18.0.3:1"), 2).done(false)
	clock.add(20 * time.Minute)
	mustBegin(t, b, fileA, ap("198.18.0.1:1"), 3).done(false) // host ends t0+1h30
	clock.add(10 * time.Minute)
	mustBegin(t, b, fileA, ap("198.18.0.1:2"), 4).done(false)
	d := mustRefuse(t, b, fileA, ap("198.18.0.1:3"), 5)
	if want := t0.Add(90 * time.Minute); !d.until.Equal(want) {
		t.Fatalf("retry at %v, want %v", d.until.Sub(t0), want.Sub(t0))
	}
	clock.add(d.until.Sub(clock.get()))
	mustBegin(t, b, fileA, ap("198.18.0.1:3"), 5)
}

// Review D1 item 4: a punch whose answer addresses are all over a dial
// limit ends at once; it is no try: T is kept, not marked, and not punched
// 3 times. Endpoints all over a limit let the relay be asked at once.
func TestPunchAnswerAllKept(t *testing.T) {
	f := newFakeNet()
	d := f.dialer()
	d.timing.answerWait = 2 * time.Second
	d.timing.relayAfter = time.Second
	budget, _ := newTestBudget()
	d.budget, d.scope = budget, fileA
	answer := ap("11.5.1.1:1")
	direct := ap("11.7.1.1:1")
	for i := range 2 {
		mustBegin(t, budget, fileA, answer, byte(i)).done(false)
		mustBegin(t, budget, fileA, direct, byte(i)).done(false)
	}
	f.answer = func(kad.Contact, uint64) ([]netip.AddrPort, error) { return []netip.AddrPort{answer}, nil }
	start := time.Now()
	_, err := d.connect(t.Context(), peer, []netip.AddrPort{direct}, []kad.Contact{relA})
	took := time.Since(start)
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := deferredUntil(err); !ok {
		t.Fatal("not kept:", err)
	}
	if len(f.punches) != 1 || took > 500*time.Millisecond {
		t.Fatalf("%d Punches in %v", len(f.punches), took)
	}
	if f.punches[0].at.Sub(start) > 300*time.Millisecond {
		t.Fatalf("relay asked after %v with every endpoint over its limit", f.punches[0].at.Sub(start))
	}
	if d.book.marked(peer, 0, time.Now()) {
		t.Fatal("peer marked unreachable without a try")
	}
	if len(f.events) != 0 {
		t.Fatalf("%d dials over the limit", len(f.events))
	}
}

// Review D1 item 7: an attempt restarted on the answer, whose old dial
// then completes anyway, is a completed attempt: the restart does not dial
// with the race over, and nothing counts as failed.
func TestRestartAfterOldAttemptWon(t *testing.T) {
	f := newFakeNet()
	d := f.dialer()
	d.timing.relayAfter = 10 * time.Millisecond
	d.timing.tries = 1
	budget, _ := newTestBudget()
	d.budget, d.scope = budget, fileA
	var mu sync.Mutex
	calls := 0
	d.dial = func(ctx context.Context, c kad.Contact) (*protocol.Session, bool, error) {
		mu.Lock()
		calls++
		first := calls == 1
		mu.Unlock()
		<-ctx.Done()
		if first {
			return &protocol.Session{}, true, nil // completed as it was cancelled
		}
		return nil, false, ctx.Err()
	}
	f.answer = func(kad.Contact, uint64) ([]netip.AddrPort, error) { return []netip.AddrPort{ep4a}, nil }
	s, err := d.connect(t.Context(), peer, []netip.AddrPort{ep4a}, []kad.Contact{relA})
	if s == nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("%d dials", calls)
	}
	if got := budget.counted(); len(got) != 0 {
		t.Fatalf("%d attempts counted after a completed one", len(got))
	}
}

// Review D1 item 5, §2.5: a redial of a queued source counts under its
// file's limits, its relays coming from unsigned records; a slot offer's
// callback is a dial for a node, in the over-all-files row only.
func TestRedialAndCallbackScope(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	client, _ := testNode(t, false)
	_, source := testNode(t, false)
	client.traversal.budget.exemptPrivate = false
	old, err := client.Connect(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	client.rememberRoutes([]*sourcePeer{{id: source.ID, eps: []netip.AddrPort{source.Endpoint}}}, fileA)
	old.Close()
	<-old.Context().Done()
	for client.liveSession(source.ID) != nil {
		time.Sleep(5 * time.Millisecond)
	}
	other := netip.AddrPortFrom(source.Endpoint.Addr(), 1)
	mustBegin(t, &client.traversal.budget, fileA, other, 1).done(false)
	mustBegin(t, &client.traversal.budget, fileA, other, 2).done(false)
	if _, err := client.redial(ctx, old); err == nil {
		t.Fatal("redial dialled past its file's limit")
	} else if _, ok := deferredUntil(err); !ok {
		t.Fatal("redial not kept:", err)
	}
	s, err := client.callback(ctx, source.ID, source.Endpoint, nil, nil)
	if err != nil || s.PeerNodeID() != source.ID {
		t.Fatal("callback held by a file's limit:", err)
	}
}

// Review D1 item 9: once 16 sources answered, the dials still running end
// rather than dial on for a download that no longer reads them.
func TestDialSourcesStopsAfterSixteen(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client, _ := testNode(t, false)
	client.traversal.timing.direct = time.Minute
	client.traversal.timing.gather = 5 * time.Second
	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	slow, err := endpoint.UDP(silent.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	peers := []*sourcePeer{{id: kad.ID{0x5}, eps: []netip.AddrPort{slow}}}
	for range activeSources {
		_, c := testNode(t, false)
		peers = append(peers, &sourcePeer{id: c.ID, eps: []netip.AddrPort{c.Endpoint}})
	}
	dials := client.dialSources(ctx, fileA, peers)
	if len(dials.sessions) != activeSources || dials.late != nil {
		t.Fatalf("%d sessions, late %v", len(dials.sessions), dials.late != nil)
	}
	select {
	case <-dials.ended:
	case <-time.After(3 * time.Second):
		t.Fatal("silent source still dialled after 16 answered")
	}
}
