package node

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"mymule/ed3k/kad"
	"mymule/ed3k/nat"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

// Scaled timings: the tests check order and lower bounds, which timers
// guarantee, and loose upper bounds.
var testTiming = dialTiming{
	headStart:   40 * time.Millisecond,
	relayAfter:  150 * time.Millisecond,
	direct:      3 * time.Second,
	relayDial:   time.Second,
	answerWait:  400 * time.Millisecond,
	probeWindow: 300 * time.Millisecond,
	tries:       3,
	mark:        30 * time.Minute,
}

type dialEvent struct {
	ep        netip.AddrPort
	at        time.Time
	cancelled time.Time
}

// fakeNet answers dials per endpoint: a delay then success, or hang until
// cancelled when the endpoint is not listed.
type fakeNet struct {
	mu      sync.Mutex
	start   time.Time
	succeed map[netip.AddrPort]time.Duration
	events  []*dialEvent
	dropped []*protocol.Session
	punches []punchCall
	answer  func(relay kad.Contact, nonce uint64) ([]netip.AddrPort, error)
	probes  map[uint64]chan transport.Probe
	shared  map[netip.AddrPort]bool // dials that reuse another caller's session
}

type punchCall struct {
	relay kad.Contact
	at    time.Time
	nonce uint64
}

func newFakeNet() *fakeNet {
	return &fakeNet{start: time.Now(), succeed: map[netip.AddrPort]time.Duration{}, probes: map[uint64]chan transport.Probe{}, shared: map[netip.AddrPort]bool{}}
}

func (f *fakeNet) dialer() *dialer {
	book := &traversal{timing: testTiming, marks: map[kad.ID]punchMark{}, retryAfter: map[[2]kad.ID]time.Time{}}
	return &dialer{
		timing: testTiming,
		dial: func(ctx context.Context, c kad.Contact) (*protocol.Session, bool, error) {
			e := &dialEvent{ep: c.Endpoint, at: time.Now()}
			f.mu.Lock()
			f.events = append(f.events, e)
			delay, ok := f.succeed[c.Endpoint]
			owned := !f.shared[c.Endpoint]
			f.mu.Unlock()
			if ok {
				select {
				case <-time.After(delay):
					return &protocol.Session{}, owned, nil
				case <-ctx.Done():
				}
			} else {
				<-ctx.Done()
			}
			f.mu.Lock()
			e.cancelled = time.Now()
			f.mu.Unlock()
			return nil, false, ctx.Err()
		},
		punch: func(ctx context.Context, relay kad.Contact, target kad.ID, nonce uint64) ([]netip.AddrPort, error) {
			f.mu.Lock()
			f.punches = append(f.punches, punchCall{relay, time.Now(), nonce})
			answer := f.answer
			f.mu.Unlock()
			if answer == nil {
				return nil, nat.ErrDeclined
			}
			return answer(relay, nonce)
		},
		expect: func(nonce uint64) (<-chan transport.Probe, func(), bool) {
			ch := make(chan transport.Probe, 4)
			f.mu.Lock()
			f.probes[nonce] = ch
			f.mu.Unlock()
			return ch, func() {}, true
		},
		drop: func(s *protocol.Session) {
			f.mu.Lock()
			f.dropped = append(f.dropped, s)
			f.mu.Unlock()
		},
		named: true,
		book:  book,
		own:   func() uint64 { return 0 },
	}
}

func (f *fakeNet) event(ep netip.AddrPort) *dialEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.events {
		if e.ep == ep {
			snapshot := *e // dials may still be ending after connect returns
			return &snapshot
		}
	}
	return nil
}

var (
	ep4a = netip.MustParseAddrPort("10.0.0.1:1")
	ep4b = netip.MustParseAddrPort("10.0.0.2:1")
	ep6a = netip.MustParseAddrPort("[fd00::1]:1")
	ep6b = netip.MustParseAddrPort("[fd00::2]:1")
	relA = kad.Contact{ID: kad.ID{0xa}, Endpoint: netip.MustParseAddrPort("10.0.1.1:1")}
	relB = kad.Contact{ID: kad.ID{0xb}, Endpoint: netip.MustParseAddrPort("10.0.1.2:1")}
	peer = kad.ID{0x77}
)

// Review N5, §8.3: IPv6 first, IPv4 250 ms (scaled) later; the first
// completed handshake wins and the other attempt is cancelled.
func TestDialIPv6HeadStart(t *testing.T) {
	f := newFakeNet()
	f.succeed[ep4a] = 0
	s, err := f.dialer().connect(t.Context(), peer, []netip.AddrPort{ep4a, ep6a}, nil)
	if err != nil || s == nil {
		t.Fatal(err)
	}
	v6, v4 := f.event(ep6a), f.event(ep4a)
	if v6 == nil || v4 == nil {
		t.Fatal("both families not dialled")
	}
	// v6's event is taken once its goroutine runs, after both timers began.
	if gap := v4.at.Sub(v6.at); gap < testTiming.headStart*3/4 {
		t.Fatalf("IPv4 started %v after IPv6, head start %v", gap, testTiming.headStart)
	}
	time.Sleep(20 * time.Millisecond)
	if f.event(ep6a).cancelled.IsZero() {
		t.Fatal("losing IPv6 attempt not cancelled")
	}
}

// Review N5: addresses of one family are dialled in parallel, not one
// after another with a 5 s timeout each.
func TestDialParallelAddresses(t *testing.T) {
	f := newFakeNet()
	f.succeed[ep4b] = 10 * time.Millisecond
	begin := time.Now()
	if _, err := f.dialer().connect(t.Context(), peer, []netip.AddrPort{ep4a, ep4b}, nil); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(begin); took > time.Second {
		t.Fatalf("dial took %v: attempts ran serially", took)
	}
	if a, b := f.event(ep4a), f.event(ep4b); b.at.Sub(a.at) > 20*time.Millisecond {
		t.Fatal("second address waited for the first")
	}
}

// Review N5, §9.5 step 1: the relay is asked 2 s (scaled) after the first
// direct attempt while that attempt goes on; T's answer endpoints and a
// PROBE source are dialled at once, in parallel (step 4).
func TestPunchWhileDirectContinues(t *testing.T) {
	f := newFakeNet()
	probeSrc := netip.MustParseAddrPort("10.0.0.9:7")
	f.succeed[probeSrc] = 200 * time.Millisecond
	f.answer = func(relay kad.Contact, nonce uint64) ([]netip.AddrPort, error) {
		f.mu.Lock()
		ch := f.probes[nonce]
		f.mu.Unlock()
		ch <- transport.Probe{Source: probeSrc, Nonce: nonce}
		return []netip.AddrPort{ep4b, ep6b}, nil
	}
	s, err := f.dialer().connect(t.Context(), peer, []netip.AddrPort{ep4a}, []kad.Contact{relA})
	if err != nil || s == nil {
		t.Fatal(err)
	}
	direct := f.event(ep4a)
	f.mu.Lock()
	punch := f.punches[0]
	f.mu.Unlock()
	if gap := punch.at.Sub(direct.at); gap < testTiming.relayAfter {
		t.Fatalf("relay asked %v after the direct attempt", gap)
	}
	if !direct.cancelled.IsZero() && direct.cancelled.Before(punch.at) {
		t.Fatal("direct attempt cancelled before the relay was asked")
	}
	b, six, src := f.event(ep4b), f.event(ep6b), f.event(probeSrc)
	if b == nil || six == nil || src == nil {
		t.Fatalf("answer endpoints and PROBE source not all dialled: %v %v %v", b, six, src)
	}
	if b.at.Sub(six.at).Abs() > 20*time.Millisecond {
		t.Fatal("answer endpoints dialled one after another")
	}
	if !b.cancelled.IsZero() && b.cancelled.Before(src.at) {
		t.Fatal("answer endpoint dial ended before the PROBE source was tried")
	}
}

// Review N6, §9.5 step 5: every relay declining marks T at once; a marked T
// is not punched again; ErrDeclined, not NOT_FOUND.
func TestPunchDeclineMarks(t *testing.T) {
	f := newFakeNet()
	d := f.dialer()
	_, err := d.connect(t.Context(), peer, nil, []kad.Contact{relA, relB})
	if !errors.Is(err, nat.ErrDeclined) || !errors.Is(err, ErrUnreachable) {
		t.Fatalf("decline surfaced as %v", err)
	}
	if len(f.punches) != 2 {
		t.Fatalf("%d punches: every listed relay is asked in the same try", len(f.punches))
	}
	if _, err = d.connect(t.Context(), peer, nil, []kad.Contact{relA, relB}); !errors.Is(err, ErrUnreachable) || len(f.punches) != 2 {
		t.Fatalf("marked peer punched again: %v", err)
	}
	moved := uint64(1)
	d.own = func() uint64 { return moved }
	if _, err = d.connect(t.Context(), peer, nil, []kad.Contact{relA}); len(f.punches) != 3 {
		t.Fatalf("own address change did not end the mark: %v", err)
	}
}

// Review N6: BUSY sets a (R, T) retry_after and the next relay is asked; a
// failed try is repeated up to 3 times, preferring relays not asked.
func TestPunchBusyAndTries(t *testing.T) {
	f := newFakeNet()
	f.answer = func(relay kad.Contact, nonce uint64) ([]netip.AddrPort, error) {
		if relay == relA {
			return nil, &protocol.RemoteError{Code: wire.Error_BUSY, RetryAfter: time.Hour}
		}
		return []netip.AddrPort{ep4b}, nil // never completes
	}
	d := f.dialer()
	_, err := d.connect(t.Context(), peer, nil, []kad.Contact{relA, relB})
	if !errors.Is(err, ErrUnreachable) {
		t.Fatal(err)
	}
	var askedA, askedB int
	for _, p := range f.punches {
		switch p.relay {
		case relA:
			askedA++
		case relB:
			askedB++
		}
	}
	if askedA != 1 || askedB != 3 {
		t.Fatalf("relay A asked %d times, B %d", askedA, askedB)
	}
	if !d.book.skip(relA.ID, peer, time.Now()) {
		t.Fatal("no (R, T) retry_after")
	}
}

// §9.5 step 4: an attempt already dialling an answer address restarts when
// the answer arrives only if no QUIC packet of T arrived on it, whatever its
// age (review N20).
func TestPunchRestartsStaleAttempt(t *testing.T) {
	for _, answered := range []bool{false, true} {
		f := newFakeNet()
		f.answer = func(kad.Contact, uint64) ([]netip.AddrPort, error) {
			f.mu.Lock()
			f.succeed[ep4a] = 0
			f.mu.Unlock()
			return []netip.AddrPort{ep4a}, nil
		}
		d := f.dialer()
		d.timing.relayAfter = 10 * time.Millisecond // a young attempt
		d.timing.answerWait = 100 * time.Millisecond
		d.timing.tries = 1
		d.answered = func(ep netip.AddrPort, id kad.ID, since time.Time) bool {
			return answered && ep == ep4a && id == peer
		}
		_, err := d.connect(t.Context(), peer, []netip.AddrPort{ep4a}, []kad.Contact{relA})
		f.mu.Lock()
		dials, cancelled := len(f.events), !f.events[0].cancelled.IsZero()
		f.mu.Unlock()
		switch {
		case !answered && (err != nil || dials < 2 || !cancelled):
			t.Fatalf("attempt with no packet from T not restarted: %d dials, %v", dials, err)
		case answered && dials != 1:
			t.Fatalf("progressing attempt restarted: %d dials", dials)
		}
	}
}

// Review N16, §9.5 step 5 All relays skipped: when every relay of T has an
// active (R, T) retry_after, no try takes place and T gets no 30 min mark.
func TestPunchAllRelaysSkipped(t *testing.T) {
	f := newFakeNet()
	f.answer = func(kad.Contact, uint64) ([]netip.AddrPort, error) {
		return nil, &protocol.RemoteError{Code: wire.Error_BUSY, RetryAfter: time.Hour}
	}
	d := f.dialer()
	_, err := d.connect(t.Context(), peer, nil, []kad.Contact{relA, relB})
	var remote *protocol.RemoteError
	if errors.Is(err, ErrUnreachable) || !errors.As(err, &remote) || remote.Code != wire.Error_BUSY || remote.RetryAfter < 59*time.Minute {
		t.Fatalf("all relays BUSY: %v", err)
	}
	if len(f.punches) != 2 {
		t.Fatalf("%d punches, want one per relay", len(f.punches))
	}
	if d.book.marked(peer, 0, time.Now()) {
		t.Fatal("T marked unreachable after its relays were all skipped")
	}
}

// Review N22: at most 4 relays are asked per try.
func TestPunchRelaysPerTry(t *testing.T) {
	f := newFakeNet()
	d := f.dialer()
	d.timing.tries = 1
	var relays []kad.Contact
	for i := range 8 {
		relays = append(relays, kad.Contact{ID: kad.ID{0xc0, byte(i)}, Endpoint: netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 2, byte(i + 1)}), 1)})
	}
	d.connect(t.Context(), peer, nil, relays)
	if len(f.punches) != relaysPerTry {
		t.Fatalf("%d relays asked in one try", len(f.punches))
	}
}

// §8.3: a second handshake completing after the winner is closed.
func TestDialClosesSecondWinner(t *testing.T) {
	f := newFakeNet()
	d := f.dialer()
	r := d.newRace(t.Context(), peer)
	first, second, shared := &protocol.Session{}, &protocol.Session{}, &protocol.Session{}
	r.win(first, true)
	r.win(second, true)
	r.win(shared, false) // review N21: reused through Connect, not the race's
	if got := <-r.won; got != first || len(f.dropped) != 1 || f.dropped[0] != second {
		t.Fatal("second handshake not closed, or a shared session closed")
	}
}

// Review N22: relays of one peer merged over several records stay bounded.
func TestSourcePeersBoundRelays(t *testing.T) {
	var routes []relayRoute
	for i := range 48 {
		routes = append(routes, relayRoute{target: peer, via: kad.Contact{ID: kad.ID{0xd0, byte(i)}, Endpoint: netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 3, byte(i + 1)}), 1)}})
	}
	peers := sourcePeers(kad.ID{1}, nil, routes)
	if len(peers) != 1 || len(peers[0].relays) != relaysPerPeer {
		t.Fatalf("merged relays: %d", len(peers[0].relays))
	}
}

// Review nits (dial.go): a BUSY's retry_after under 1 min is kept as
// given, 1 min without one; a marked peer whose direct attempts fail ends
// with ErrUnreachable, not a NOT_FOUND-style error.
func TestPunchRetryAfterAndMarkedError(t *testing.T) {
	f := newFakeNet()
	f.answer = func(relay kad.Contact, nonce uint64) ([]netip.AddrPort, error) {
		if relay == relA {
			return nil, &protocol.RemoteError{Code: wire.Error_BUSY, RetryAfter: 5 * time.Second}
		}
		return nil, &protocol.RemoteError{Code: wire.Error_BUSY}
	}
	d := f.dialer()
	d.timing.tries = 1
	start := time.Now()
	d.connect(t.Context(), peer, nil, []kad.Contact{relA, relB})
	for _, c := range []struct {
		relay kad.Contact
		want  time.Duration
	}{{relA, 5 * time.Second}, {relB, time.Minute}} {
		until := d.book.retryAfter[[2]kad.ID{c.relay.ID, peer}]
		if got := until.Sub(start); got < c.want || got > c.want+time.Second {
			t.Errorf("relay %x: retry_after %v, want %v", c.relay.ID[0], got, c.want)
		}
	}
	d.book.mark(peer, 0, time.Now())
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	d.timing.direct = 50 * time.Millisecond
	if _, err := d.connect(ctx, peer, []netip.AddrPort{ep4a}, []kad.Contact{relA}); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("marked peer: %v", err)
	}
}
