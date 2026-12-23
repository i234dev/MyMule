package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transfer"
	"mymule/ed3k/transport"
)

type budgetClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *budgetClock) get() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *budgetClock) add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func newTestBudget() (*dialBudget, *budgetClock) {
	clock := &budgetClock{now: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
	return &dialBudget{now: clock.get}, clock
}

var (
	fileA = fileScope(filehash.Digest{0xa})
	fileB = fileScope(filehash.Digest{0xb})
)

// counted copies the attempts counted now.
func (b *dialBudget) counted() []dialAttempt {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []dialAttempt
	for _, list := range b.hosts {
		for _, a := range list {
			out = append(out, *a)
		}
	}
	return out
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

// mustBegin counts one attempt and fails the test if it is refused.
func mustBegin(t *testing.T, b *dialBudget, scope dialScope, ep netip.AddrPort, id byte) *dialCharge {
	t.Helper()
	c, err := b.begin(scope, ep, kad.ID{id})
	if err != nil {
		t.Fatalf("%v refused: %v", ep, err)
	}
	return c
}

func mustRefuse(t *testing.T, b *dialBudget, scope dialScope, ep netip.AddrPort, id byte) *dialDeferred {
	t.Helper()
	_, err := b.begin(scope, ep, kad.ID{id})
	var d *dialDeferred
	if !errors.As(err, &d) {
		t.Fatalf("%v dialled beyond the limit", ep)
	}
	return d
}

// Review D1, ip-diversity.md §2.5: per file, 2 failed or pending dials
// per host, 4 per site, 8 per block, each hour.
func TestDialBudgetPerFile(t *testing.T) {
	b, _ := newTestBudget()
	// 48 false records at one host: 2 dialled, the rest kept.
	mustBegin(t, b, fileA, ap("198.18.0.1:1"), 1).done(false)
	mustBegin(t, b, fileA, ap("198.18.0.1:2"), 2) // pending counts too
	for i := 3; i < 48; i++ {
		mustRefuse(t, b, fileA, ap(fmt.Sprintf("198.18.0.1:%d", i)), byte(i))
	}
	// Site: 4 per /24 over its hosts.
	mustBegin(t, b, fileA, ap("198.18.0.2:1"), 50).done(false)
	mustBegin(t, b, fileA, ap("198.18.0.3:1"), 51).done(false)
	mustRefuse(t, b, fileA, ap("198.18.0.4:1"), 52)
	// Block: 8 per /16 over its sites.
	for i := 1; i <= 4; i++ {
		mustBegin(t, b, fileA, ap(fmt.Sprintf("198.18.%d.1:1", i)), byte(60+i)).done(false)
	}
	mustRefuse(t, b, fileA, ap("198.18.9.1:1"), 70)
	// Another block is untouched; IPv6 hosts are /64s.
	mustBegin(t, b, fileA, ap("[2600:1::1]:1"), 80).done(false)
	mustBegin(t, b, fileA, ap("[2600:1::2]:1"), 81).done(false)
	mustRefuse(t, b, fileA, ap("[2600:1::ffff:3]:1"), 82)
	mustBegin(t, b, fileA, ap("[2600:1:0:1::1]:1"), 83).done(false)
	// Another file has its own per-file count (§2.5: one answer can't use
	// up a node's attempts for other downloads).
	mustBegin(t, b, fileB, ap("198.18.0.4:1"), 90).done(false)
	mustBegin(t, b, fileB, ap("198.18.9.1:1"), 91).done(false)
}

// Review D1, §2.5: over all files, 8 per host and hour; a node dial (slot
// offer callback, redial) counts in that row only.
func TestDialBudgetOverAllFiles(t *testing.T) {
	b, _ := newTestBudget()
	host := "203.0.113.7" // only parsed, never dialled
	for f := range 4 {
		scope := fileScope(filehash.Digest{byte(f)})
		mustBegin(t, b, scope, ap(host+":1"), byte(2*f)).done(false)
		mustBegin(t, b, scope, ap(host+":2"), byte(2*f+1)).done(false)
	}
	mustRefuse(t, b, fileScope(filehash.Digest{9}), ap(host+":3"), 20)
	mustRefuse(t, b, dialScope{}, ap(host+":3"), 21)
	// Node dials alone are bounded by the same row.
	b2, _ := newTestBudget()
	for i := range 8 {
		mustBegin(t, b2, dialScope{}, ap(host+":1"), byte(i)).done(false)
	}
	mustRefuse(t, b2, dialScope{}, ap(host+":1"), 9)
	mustRefuse(t, b2, fileA, ap(host+":1"), 9)
}

// Review D1, §2.5: an attempt completing its handshake with the expected
// node ID does not count, so honest sources at one address are dialled
// without limit; one given up counts as failed.
func TestDialBudgetSuccessUncounts(t *testing.T) {
	b, _ := newTestBudget()
	for i := range 50 {
		mustBegin(t, b, fileA, ap("198.18.0.1:1"), byte(i)).done(true)
	}
	c := mustBegin(t, b, fileA, ap("198.18.0.1:1"), 100)
	c.done(false) // given up, e.g. download closed
	c.done(true)  // a second report of the same hold changes nothing
	mustBegin(t, b, fileA, ap("198.18.0.1:1"), 101).done(false)
	mustRefuse(t, b, fileA, ap("198.18.0.1:1"), 102)
	// cancel: never dialled, not counted.
	b2, _ := newTestBudget()
	for i := range 10 {
		mustBegin(t, b2, fileA, ap("198.18.0.1:1"), byte(i)).cancel()
	}
	mustBegin(t, b2, fileA, ap("198.18.0.1:1"), 20)
}

// Review D1, §2.5: a failed attempt counts for an hour; the deferred
// address is kept and its retry time is when the first one stops
// counting. A pending attempt counts until it ends.
func TestDialBudgetHourlyWindow(t *testing.T) {
	b, clock := newTestBudget()
	start := clock.get()
	mustBegin(t, b, fileA, ap("198.18.0.1:1"), 1).done(false)
	clock.add(10 * time.Minute)
	mustBegin(t, b, fileA, ap("198.18.0.1:2"), 2).done(false)
	d := mustRefuse(t, b, fileA, ap("198.18.0.1:3"), 3)
	if !d.until.Equal(start.Add(time.Hour)) {
		t.Fatalf("retry at %v, want %v", d.until, start.Add(time.Hour))
	}
	clock.add(50*time.Minute - time.Second)
	mustRefuse(t, b, fileA, ap("198.18.0.1:3"), 3)
	clock.add(time.Second)
	mustBegin(t, b, fileA, ap("198.18.0.1:3"), 3)
	// Two pending now (the 10 min one is still within its hour, the new
	// one pending): the wait is the poll time, not an hour.
	d = mustRefuse(t, b, fileA, ap("198.18.0.1:4"), 4)
	if d.until.After(clock.get().Add(dialPendingWake)) {
		t.Fatalf("pending attempt blocks until %v", d.until)
	}
	// A pending attempt outlives the window: it counts until it ends.
	b2, clock2 := newTestBudget()
	c1 := mustBegin(t, b2, fileA, ap("198.18.0.1:1"), 1)
	mustBegin(t, b2, fileA, ap("198.18.0.1:2"), 2)
	clock2.add(2 * time.Hour)
	mustRefuse(t, b2, fileA, ap("198.18.0.1:3"), 3)
	c1.done(true)
	mustBegin(t, b2, fileA, ap("198.18.0.1:3"), 3)
}

// §2.5: an attempt made for several files counts under each, once over
// all files.
func TestDialBudgetSharedAttempt(t *testing.T) {
	b, _ := newTestBudget()
	ep := ap("198.18.0.1:1")
	a := mustBegin(t, b, fileA, ep, 1)
	shared := mustBegin(t, b, fileB, ep, 1)
	a.done(false) // fileA gave up; fileB's dial goes on
	if got := b.counted(); len(got) != 1 || !got[0].pending {
		t.Fatalf("%d attempts, pending %v", len(got), len(got) > 0 && got[0].pending)
	}
	shared.done(false)
	// Counted under both files: each has one more at the host.
	mustBegin(t, b, fileA, ap("198.18.0.1:2"), 2).done(false)
	mustRefuse(t, b, fileA, ap("198.18.0.1:3"), 3)
	mustBegin(t, b, fileB, ap("198.18.0.1:2"), 4).done(false)
	mustRefuse(t, b, fileB, ap("198.18.0.1:3"), 3)
	// Over all files: 3 attempts, not 4.
	for i := range 5 {
		mustBegin(t, b, dialScope{}, ap("198.18.0.1:9"), byte(10+i)).done(false)
	}
	mustRefuse(t, b, dialScope{}, ap("198.18.0.1:9"), 20)
}

// ip-diversity.md §1: private addresses in a named network are exempt from
// every limit; 100.64.0.0/10 is not private and exempt nowhere.
func TestDialBudgetPrivateExempt(t *testing.T) {
	b, _ := newTestBudget()
	b.exemptPrivate = true
	for i := range 20 {
		mustBegin(t, b, fileA, ap("192.168.1.5:1"), byte(i)).done(false)
		mustBegin(t, b, fileA, ap("127.0.0.1:1"), byte(i)).done(false)
	}
	mustBegin(t, b, fileA, ap("100.64.0.1:1"), 1).done(false)
	mustBegin(t, b, fileA, ap("100.64.0.1:1"), 2).done(false)
	mustRefuse(t, b, fileA, ap("100.64.0.1:1"), 3)
	b.exemptPrivate = false // public network: no exemption
	mustBegin(t, b, fileA, ap("192.168.1.5:1"), 1).done(false)
	mustBegin(t, b, fileA, ap("192.168.1.5:1"), 2).done(false)
	mustRefuse(t, b, fileA, ap("192.168.1.5:1"), 3)
}

// Review D1, §2.5, Protocol.md §10.3: relays and PROBE sources count; a
// relay refusing the Punch (DENIED, NOT_FOUND, UNSUPPORTED) is a failed dial
// at its address, also on a connection open before; BUSY is not.
func TestDialBudgetRelaysAndProbes(t *testing.T) {
	cases := []struct {
		err       error
		connected bool
		counts    bool
	}{
		{&protocol.RemoteError{Code: wire.Error_NOT_FOUND}, false, true},
		{&protocol.RemoteError{Code: wire.Error_DENIED}, true, true},
		{&protocol.RemoteError{Code: wire.Error_UNSUPPORTED}, true, true},
		{&relayConnectError{context.DeadlineExceeded}, false, true},
		{&protocol.RemoteError{Code: wire.Error_BUSY}, false, false},
		{&protocol.RemoteError{Code: wire.Error_BUSY}, true, false},
	}
	for _, tc := range cases {
		f := newFakeNet()
		d := f.dialer()
		d.timing.tries = 1
		budget, _ := newTestBudget()
		d.budget, d.scope = budget, fileA
		d.connected = func(kad.Contact) bool { return tc.connected }
		f.answer = func(kad.Contact, uint64) ([]netip.AddrPort, error) { return nil, tc.err }
		d.connect(t.Context(), peer, nil, []kad.Contact{relA})
		if n := len(budget.counted()); n != 0 != tc.counts || n > 1 {
			t.Fatalf("%v (connected %v): %d attempts counted", tc.err, tc.connected, n)
		}
	}

	// A relay over its limit is not asked; the peer is kept, not marked.
	f := newFakeNet()
	d := f.dialer()
	budget, _ := newTestBudget()
	d.budget, d.scope = budget, fileA
	mustBegin(t, budget, fileA, relA.Endpoint, 1).done(false)
	mustBegin(t, budget, fileA, relA.Endpoint, 2).done(false)
	_, err := d.connect(t.Context(), peer, nil, []kad.Contact{relA})
	if _, ok := deferredUntil(err); !ok || len(f.punches) != 0 {
		t.Fatalf("relay over its limit asked (%d punches): %v", len(f.punches), err)
	}
	if d.book.marked(peer, 0, time.Now()) {
		t.Fatal("peer marked unreachable without a try")
	}

	// The answer's endpoints and a PROBE source are dialled under the
	// limits too; a restart at the same address is one attempt.
	f = newFakeNet()
	d = f.dialer()
	d.timing.tries = 1
	budget, _ = newTestBudget()
	d.budget, d.scope = budget, fileA
	answer := ap("11.5.1.1:1")
	probeSrc := ap("11.6.1.1:1")
	f.answer = func(_ kad.Contact, nonce uint64) ([]netip.AddrPort, error) {
		f.mu.Lock()
		ch := f.probes[nonce]
		f.mu.Unlock()
		ch <- transport.Probe{Source: probeSrc, Nonce: nonce}
		return []netip.AddrPort{answer}, nil
	}
	direct := answer
	if _, err := d.connect(t.Context(), peer, []netip.AddrPort{direct}, []kad.Contact{relA}); err == nil {
		t.Fatal("connected to nobody")
	}
	hosts := map[netip.Prefix]int{}
	for _, a := range budget.counted() {
		hosts[a.groups.host]++
	}
	if hosts[dialGroupsOf(answer.Addr()).host] != 1 || hosts[dialGroupsOf(probeSrc.Addr()).host] != 1 {
		t.Fatalf("counted %v", hosts)
	}
}

// Review D1 item 1, §2.5: a source over a limit is not dialled. While
// another source of the download is being dialled it waits, and is dialled
// as soon as the budget makes room: here the pending attempt blocking it
// completes, and the source goes on at once, not after a poll or an hour.
// Once no source is being dialled, it is kept for the caller at once.
func TestDialBudgetDeferredSourceRetried(t *testing.T) {
	n, _ := testNode(t, false)
	clock := &budgetClock{now: time.Now()}
	n.traversal.budget.now = clock.get
	n.traversal.budget.exemptPrivate = false
	n.traversal.timing.deferPoll = time.Hour // only a budget change wakes it
	n.traversal.timing.direct = 100 * time.Millisecond
	var dials atomic.Int32
	n.traversal.dialed = func(kad.Contact) { dials.Add(1) }
	ep := ap("127.0.0.3:9")
	mustBegin(t, &n.traversal.budget, fileA, ep, 1).done(false)
	honest := mustBegin(t, &n.traversal.budget, fileA, ep, 2) // pending
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	gate := newDialGate(2) // this source, and the one holding the pending dial
	out := &sourceDials{}
	slots := make(chan struct{}, 1)
	slots <- struct{}{} // held by the call
	done := make(chan *protocol.Session, 1)
	go func() {
		done <- n.reachSource(ctx, fileA, &sourcePeer{id: kad.ID{3}, eps: []netip.AddrPort{ep}}, gate, slots, out)
	}()
	time.Sleep(200 * time.Millisecond)
	if dials.Load() != 0 {
		t.Fatal("dialled over the limit")
	}
	select {
	case <-done:
		t.Fatal("source over the limit given up while another dial runs")
	default:
	}
	honest.done(true) // the honest source behind that host answered
	select {
	case s := <-done:
		if s != nil || dials.Load() != 1 || len(out.kept) != 0 {
			t.Fatalf("session %v, %d dials, %d kept", s, dials.Load(), len(out.kept))
		}
	case <-ctx.Done():
		t.Fatal("kept source not dialled once the budget made room")
	}

	// Nothing else dialling: kept at once with its retry time.
	dials.Store(0)
	start := clock.get()
	mustBegin(t, &n.traversal.budget, fileB, ep, 1).done(false)
	mustBegin(t, &n.traversal.budget, fileB, ep, 2).done(false)
	out = &sourceDials{}
	began := time.Now()
	slots <- struct{}{}
	if s := n.reachSource(ctx, fileB, &sourcePeer{id: kad.ID{4}, eps: []netip.AddrPort{ep}}, newDialGate(1), slots, out); s != nil {
		t.Fatal("session over the limit")
	}
	if took := time.Since(began); took > time.Second || dials.Load() != 0 {
		t.Fatalf("took %v, %d dials", took, dials.Load())
	}
	if len(out.kept) != 1 || !out.retry.Equal(start.Add(time.Hour)) {
		t.Fatalf("%d kept, retry %v, want %v", len(out.kept), out.retry, start.Add(time.Hour))
	}
}

// Review D1: 48 false source records naming one host cost at most 2 dials
// there for the file, while a real source still downloads.
func TestFalseSourcesBoundedRealSourceDownloads(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	client, _ := testNode(t, false)
	real, realContact := testNode(t, false)
	// Loopback is private and exempt in the test network; count it here as
	// the public network counts a public victim.
	client.traversal.budget.exemptPrivate = false
	client.traversal.timing.direct = 300 * time.Millisecond
	client.traversal.timing.gather = 200 * time.Millisecond
	victim, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		t.Skip("127.0.0.2 unavailable:", err)
	}
	defer victim.Close()
	victimEp, err := endpoint.UDP(victim.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var victimDials, realDials int
	client.traversal.dialed = func(c kad.Contact) {
		mu.Lock()
		defer mu.Unlock()
		switch c.Endpoint.Addr() {
		case victimEp.Addr():
			victimDials++
		case realContact.Endpoint.Addr():
			realDials++
		}
	}
	data := bytes.Repeat([]byte("ed3k"), filehash.PieceSize/4+77)
	file, err := transfer.IndexFile(bytes.NewReader(data), int64(len(data)), "file")
	if err != nil {
		t.Fatal(err)
	}
	real.Share(file)
	var sources []kad.Contact
	for i := range 47 {
		sources = append(sources, kad.Contact{ID: kad.ID{0xee, byte(i)}, Endpoint: netip.AddrPortFrom(victimEp.Addr(), victimEp.Port()+uint16(i))})
	}
	sources = append(sources, realContact)
	dst, err := os.CreateTemp(t.TempDir(), "dl")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if err := client.Resume(ctx, sources, file.Root(), file.Size(), dst, nil); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(data))
	if _, err := dst.ReadAt(got, 0); err != nil || !bytes.Equal(got, data) {
		t.Fatal("wrong file", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if victimDials > dialFileHost || victimDials == 0 {
		t.Fatalf("%d dials at the victim host, limit %d", victimDials, dialFileHost)
	}
	if realDials == 0 {
		t.Fatal("real source not dialled")
	}
}
