package node

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	"mymule/ed3k/nat"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

// ErrUnreachable: punching the peer failed; it is not punched again for
// 30 min, or until the node's own address changes (§9.5 step 5).
var ErrUnreachable = errors.New("ed3k: peer unreachable")

// dialTiming holds the initial values of §8.3 and §9.5.
type dialTiming struct {
	headStart   time.Duration // IPv6 first, IPv4 this much later (§8.3)
	relayAfter  time.Duration // relay asked if no handshake after the first direct attempt (§9.5 step 1)
	direct      time.Duration // one direct handshake attempt
	relayDial   time.Duration // connecting to one relay
	answerWait  time.Duration // try failed without handshake after the relay's answer (§9.5 step 5)
	probeWindow time.Duration // a PROBE counts until this long after the answer (§9.5 step 4)
	tries       int
	mark        time.Duration
	gather      time.Duration // sources of one download waited for after the first answered (review N30)
}

var defaultTiming = dialTiming{
	headStart:   250 * time.Millisecond,
	relayAfter:  2 * time.Second,
	direct:      10 * time.Second,
	relayDial:   5 * time.Second,
	answerWait:  8 * time.Second,
	probeWindow: 5 * time.Second,
	tries:       3,
	mark:        30 * time.Minute,
	gather:      15 * time.Second,
}

// traversal holds the NAT traversal state of a node (§8.3, §9.5).
type traversal struct {
	inbox  *nat.ProbeInbox
	timing dialTiming

	mu         sync.Mutex
	marks      map[kad.ID]punchMark
	retryAfter map[[2]kad.ID]time.Time  // (R, T)
	local      [2]uint64                // local address changes by family
	routes     map[kad.ID][]kad.Contact // relays of recent sources, for redials
	socket     [2]netip.AddrPort        // socket's address by family (§9.2)
}

type punchMark struct {
	until time.Time
	own   uint64
}

func (t *traversal) init(ctx context.Context, probes <-chan transport.Probe, named bool) {
	t.inbox = nat.NewProbeInbox(ctx, probes, named)
	t.timing = defaultTiming
	t.marks = make(map[kad.ID]punchMark)
	t.retryAfter = make(map[[2]kad.ID]time.Time)
	t.routes = make(map[kad.ID][]kad.Contact)
}

func (t *traversal) marked(id kad.ID, own uint64, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	m, ok := t.marks[id]
	if ok && (!now.Before(m.until) || m.own != own) {
		delete(t.marks, id)
		return false
	}
	return ok
}

func (t *traversal) mark(id kad.ID, own uint64, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.marks) >= 4096 {
		for k, m := range t.marks {
			if !now.Before(m.until) || m.own != own {
				delete(t.marks, k)
			}
		}
		if len(t.marks) >= 4096 {
			return
		}
	}
	t.marks[id] = punchMark{now.Add(t.timing.mark), own}
}

func (t *traversal) skip(relay, target kad.ID, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	until, ok := t.retryAfter[[2]kad.ID{relay, target}]
	if ok && !now.Before(until) {
		delete(t.retryAfter, [2]kad.ID{relay, target})
		return false
	}
	return ok
}

func (t *traversal) busy(relay, target kad.ID, wait time.Duration, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.retryAfter) >= 4096 {
		for k, until := range t.retryAfter {
			if !now.Before(until) {
				delete(t.retryAfter, k)
			}
		}
		if len(t.retryAfter) >= 4096 {
			return
		}
	}
	t.retryAfter[[2]kad.ID{relay, target}] = now.Add(min(max(wait, time.Second), time.Hour))
}

// skippedUntil returns when the first active (R, T) retry_after of relays
// ends, zero if one of them has none.
func (t *traversal) skippedUntil(relays []kad.Contact, target kad.ID, now time.Time) time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	var first time.Time
	for _, r := range relays {
		until, ok := t.retryAfter[[2]kad.ID{r.ID, target}]
		if !ok || !now.Before(until) {
			return time.Time{}
		}
		if first.IsZero() || until.Before(first) {
			first = until
		}
	}
	return first
}

// Relays asked per try at most, and relays of one peer kept from its
// records (review N22): a Peer record lists at most 2 per family (§9.4),
// so forged records cannot multiply the Punches of one try.
const (
	relaysPerTry  = 4
	relaysPerPeer = 4
)

// dialer runs the dial race of §8.3 and the punch tries of §9.5 over
// injected operations, so the timing can be tested without a network.
type dialer struct {
	timing dialTiming
	// dial connects to one address; owned reports that this call opened
	// the session rather than reusing one another caller holds.
	dial   func(context.Context, kad.Contact) (s *protocol.Session, owned bool, err error)
	punch  func(ctx context.Context, relay kad.Contact, target kad.ID, nonce uint64) ([]netip.AddrPort, error)
	expect func(nonce uint64) (<-chan transport.Probe, func(), bool)
	drop   func(*protocol.Session)
	// answered reports that a QUIC packet of peer arrived from ep since
	// (§9.5 step 4); nil: none known.
	answered func(ep netip.AddrPort, peer kad.ID, since time.Time) bool
	named    bool
	book     *traversal
	own      func() uint64
}

func (n *Node) dialer() *dialer {
	return &dialer{
		timing: n.traversal.timing,
		dial:   n.dialOwned,
		punch: func(ctx context.Context, relay kad.Contact, target kad.ID, nonce uint64) ([]netip.AddrPort, error) {
			connect, cancel := context.WithTimeout(ctx, n.traversal.timing.relayDial)
			s, err := n.Connect(connect, relay)
			cancel()
			if err != nil {
				return nil, err
			}
			return n.relays.Punch(ctx, s, target, nonce)
		},
		expect:   func(nonce uint64) (<-chan transport.Probe, func(), bool) { return n.traversal.inbox.Expect(nonce, 8) },
		drop:     n.dropLoser,
		answered: n.socket.dialAnswered,
		named:    n.config.NetworkName != "",
		book:     &n.traversal,
		own:      n.ownAddress,
	}
}

// dialOwned is Connect for the dial race. A session Connect reuses (live,
// the peer's kept connection whichever side opened it, or a dial already
// pending for that address, e.g. of a lookup or a PROBE source) is not
// owned: the race never closes it (review N21, N31). A session the peer
// opened is never owned.
func (n *Node) dialOwned(ctx context.Context, c kad.Contact) (*protocol.Session, bool, error) {
	n.mu.Lock()
	shared := n.pending[c] != nil || usableSession(n.live[c])
	n.mu.Unlock()
	// The peer's kept session in that family, whichever side opened it.
	if usableSession(protocol.PeerSession(n.tr, c.ID, c.Endpoint.Addr().Is4())) {
		shared = true
	}
	s, err := n.Connect(ctx, c)
	if err != nil {
		return nil, false, err
	}
	return s, !shared && s.Initiated(), nil
}

// dropLoser closes a race loser the race opened itself (§8.3). It leaves
// the live map first, so no later Connect hands it out.
func (n *Node) dropLoser(s *protocol.Session) {
	n.mu.Lock()
	for c, live := range n.live {
		if live == s {
			delete(n.live, c)
		}
	}
	n.mu.Unlock()
	s.Close()
}

// ownAddress changes whenever the local address or the adopted endpoint
// changes in either family (§9.5 Address change).
func (n *Node) ownAddress() uint64 {
	return n.ownAddressIn(false) + n.ownAddressIn(true)
}

// ownAddressIn changes whenever the local address or the adopted endpoint
// changes in one family: a change there makes its next ReachTest due
// (§9.2 Testing again), one in the other family does not.
func (n *Node) ownAddressIn(v6 bool) uint64 {
	n.traversal.mu.Lock()
	local := n.traversal.local[familyIndex(v6)]
	n.traversal.mu.Unlock()
	return local + n.observed.Changes(v6)
}

// reachPeer connects to id: an open session if any, else the dial race over
// eps and, when that does not complete, punch tries through relays.
func (n *Node) reachPeer(ctx context.Context, id kad.ID, eps []netip.AddrPort, relays []kad.Contact) (*protocol.Session, error) {
	if s := n.liveSession(id); s != nil {
		return s, nil
	}
	v4, v6 := n.families()
	eps = slices.DeleteFunc(slices.Clone(eps), func(ep netip.AddrPort) bool {
		return ep.Addr().Is6() && !v6 || ep.Addr().Is4() && !v4
	})
	return n.dialer().connect(ctx, id, eps, relays)
}

// liveSession returns a usable session with id: one this node opened, else
// the peer's kept connection in either family, whichever side opened it
// (§4.6: it carries the requests of both sides; review N31).
func (n *Node) liveSession(id kad.ID) *protocol.Session {
	n.mu.Lock()
	for c, s := range n.live {
		if c.ID == id && usableSession(s) {
			n.mu.Unlock()
			return s
		}
	}
	n.mu.Unlock()
	for _, ipv4 := range []bool{false, true} {
		if s := protocol.PeerSession(n.tr, id, ipv4); usableSession(s) {
			return s
		}
	}
	return nil
}

// families reports which address families the node's socket can send from.
func (n *Node) families() (v4, v6 bool) {
	local, err := endpoint.UDP(n.socket.LocalAddr())
	if err != nil {
		return true, true
	}
	ip := local.Addr()
	if ip.Is4() {
		return true, false
	}
	return ip.IsUnspecified(), true
}

// connect makes up to the configured number of tries (§9.5 step 5).
func (d *dialer) connect(ctx context.Context, id kad.ID, eps []netip.AddrPort, relays []kad.Contact) (*protocol.Session, error) {
	marked := d.book != nil && len(relays) > 0 && d.book.marked(id, d.own(), time.Now())
	if marked {
		relays = nil // marked: direct attempts only
		if len(eps) == 0 {
			return nil, ErrUnreachable
		}
	}
	var last []kad.Contact
	var errs []error
	for counted := 0; counted < max(1, d.timing.tries); {
		order := preferUnasked(relays, last)
		s, out := d.try(ctx, id, eps, order)
		if s != nil {
			return s, nil
		}
		errs = append(errs, out.errs...)
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		if len(relays) == 0 {
			break
		}
		if len(out.asked) == 0 {
			// §9.5 step 5 All relays skipped: every relay has an active
			// (R, T) retry_after. No try took place and T gets no mark;
			// it is given up for now, tries counted before stay counted.
			busy := &protocol.RemoteError{Code: wire.Error_BUSY}
			if d.book != nil {
				if until := d.book.skippedUntil(relays, id, time.Now()); !until.IsZero() {
					busy.RetryAfter = time.Until(until)
				}
			}
			return nil, errors.Join(append(errs, busy)...)
		}
		counted++
		if out.declined == len(relays) {
			d.markUnreachable(id)
			return nil, errors.Join(append(errs, nat.ErrDeclined, ErrUnreachable)...)
		}
		last = out.asked
	}
	if marked {
		return nil, errors.Join(append(errs, ErrUnreachable)...)
	}
	if len(relays) == 0 {
		if len(errs) == 0 {
			errs = append(errs, &protocol.RemoteError{Code: wire.Error_NOT_FOUND})
		}
		return nil, errors.Join(errs...)
	}
	d.markUnreachable(id)
	return nil, errors.Join(append(errs, ErrUnreachable)...)
}

func (d *dialer) markUnreachable(id kad.ID) {
	if d.book != nil {
		d.book.mark(id, d.own(), time.Now())
	}
}

// preferUnasked puts relays the last try did not ask first.
func preferUnasked(relays, last []kad.Contact) []kad.Contact {
	out := make([]kad.Contact, 0, len(relays))
	for _, r := range relays {
		if !slices.Contains(last, r) {
			out = append(out, r)
		}
	}
	for _, r := range relays {
		if slices.Contains(last, r) {
			out = append(out, r)
		}
	}
	return out
}

type tryOutcome struct {
	asked    []kad.Contact
	declined int
	errs     []error
}

// race runs one handshake per address and keeps the first to complete;
// the others are cancelled, or closed with CLOSED if they complete too
// (§8.3).
type race struct {
	d        *dialer
	ctx      context.Context
	cancel   context.CancelFunc
	id       kad.ID
	won      chan *protocol.Session
	mu       sync.Mutex
	winner   *protocol.Session
	attempts map[netip.AddrPort]*attempt
	errs     []error
	wg       sync.WaitGroup
}

type attempt struct {
	cancel  context.CancelFunc
	started time.Time
	done    chan struct{}
}

func (d *dialer) newRace(ctx context.Context, id kad.ID) *race {
	ctx, cancel := context.WithCancel(ctx)
	return &race{d: d, ctx: ctx, cancel: cancel, id: id, won: make(chan *protocol.Session, 1), attempts: make(map[netip.AddrPort]*attempt)}
}

// start dials ep after delay unless an attempt to ep is running.
func (r *race) start(ep netip.AddrPort, delay time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.winner != nil || r.ctx.Err() != nil {
		return
	}
	if a := r.attempts[ep]; a != nil {
		select {
		case <-a.done:
		default:
			return
		}
	}
	r.launchLocked(ep, delay, nil)
}

// restart dials an answer address anew unless a QUIC packet of the peer
// already arrived on the running attempt (§9.5 step 4): its Initials then
// fall into T's 5 s of PROBEs without killing a progressing handshake. The
// obfuscation layer tells, by a datagram under the dial's key; the
// attempt's age is no sign (review N20).
func (r *race) restart(ep netip.AddrPort) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.winner != nil || r.ctx.Err() != nil {
		return
	}
	old := r.attempts[ep]
	if old != nil {
		select {
		case <-old.done:
			old = nil
		default:
			if r.d.answered != nil && r.d.answered(ep, r.id, old.started) {
				return
			}
			old.cancel()
		}
	}
	r.launchLocked(ep, 0, old)
}

func (r *race) launchLocked(ep netip.AddrPort, delay time.Duration, previous *attempt) {
	ctx, cancel := context.WithCancel(r.ctx)
	a := &attempt{cancel: cancel, started: time.Now().Add(delay), done: make(chan struct{})}
	r.attempts[ep] = a
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer close(a.done)
		defer cancel()
		if previous != nil {
			<-previous.done
		}
		if delay > 0 {
			t := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
		dial, stop := context.WithTimeout(ctx, r.d.timing.direct)
		s, owned, err := r.d.dial(dial, kad.Contact{ID: r.id, Endpoint: ep})
		stop()
		if err != nil {
			r.mu.Lock()
			if ctx.Err() == nil {
				r.errs = append(r.errs, err)
			}
			r.mu.Unlock()
			return
		}
		r.win(s, owned)
	}()
}

// win keeps the first session; a later one is closed with CLOSED (§8.3)
// only when the race opened it: one shared through Connect with a lookup
// or another dial stays (review N21).
func (r *race) win(s *protocol.Session, owned bool) {
	r.mu.Lock()
	if r.winner == nil {
		r.winner = s
		r.mu.Unlock()
		r.won <- s
		r.cancel()
		return
	}
	first := r.winner
	r.mu.Unlock()
	if s != first && owned && r.d.drop != nil {
		r.d.drop(s)
	}
}

// idle is closed when every attempt started so far has ended.
func (r *race) idle() <-chan struct{} {
	ch := make(chan struct{})
	go func() { r.wg.Wait(); close(ch) }()
	return ch
}

// direct starts the attempts to eps: IPv6 first, IPv4 headStart later when
// both families are there (§8.3); several addresses of one family at once.
func (r *race) direct(eps []netip.AddrPort) {
	has6 := slices.ContainsFunc(eps, func(ep netip.AddrPort) bool { return ep.Addr().Is6() })
	has4 := slices.ContainsFunc(eps, func(ep netip.AddrPort) bool { return ep.Addr().Is4() })
	for _, ep := range eps {
		delay := time.Duration(0)
		if ep.Addr().Is4() && has6 && has4 {
			delay = r.d.timing.headStart
		}
		r.start(ep, delay)
	}
}

// try is one try of §9.5: direct attempts, then after relayAfter (at once
// without endpoints) T's relays one by one while direct attempts go on.
func (d *dialer) try(ctx context.Context, id kad.ID, eps []netip.AddrPort, relays []kad.Contact) (*protocol.Session, tryOutcome) {
	r := d.newRace(ctx, id)
	defer r.cancel()
	var out tryOutcome
	finish := func() tryOutcome {
		r.mu.Lock()
		defer r.mu.Unlock()
		out.errs = append(out.errs, r.errs...)
		return out
	}
	r.direct(eps)
	if len(relays) > 0 {
		wait := d.timing.relayAfter
		if len(eps) == 0 {
			wait = 0
		}
		timer := time.NewTimer(wait)
		select {
		case s := <-r.won:
			timer.Stop()
			return s, finish()
		case <-ctx.Done():
			timer.Stop()
			return nil, finish()
		case <-timer.C:
		}
	}
	for _, relay := range relays {
		if len(out.asked) >= relaysPerTry {
			break
		}
		if d.book != nil && d.book.skip(relay.ID, id, time.Now()) {
			continue
		}
		out.asked = append(out.asked, relay)
		s, answered, err := d.viaRelay(r, relay, id, eps)
		if s != nil {
			return s, finish()
		}
		if answered || ctx.Err() != nil {
			return nil, finish() // failed: no handshake answerWait after the answer
		}
		var remote *protocol.RemoteError
		switch {
		case errors.Is(err, nat.ErrDeclined):
			out.declined++
		case errors.As(err, &remote) && remote.Code == wire.Error_BUSY && d.book != nil:
			// I cannot tell whether R or T was busy (§9.5 step 1). The
			// retry_after given holds, shorter than 1 min too; without
			// one, the common default of 1 min (§5.6).
			d.book.busy(relay.ID, id, remote.RetryDelay(0), time.Now())
		}
		if err != nil {
			out.errs = append(out.errs, err)
		}
	}
	select {
	case s := <-r.won:
		return s, finish()
	case <-r.idle():
		select {
		case s := <-r.won:
			return s, finish()
		default:
		}
		return nil, finish()
	case <-ctx.Done():
		return nil, finish()
	}
}

// viaRelay sends one Punch through relay. On an answer it dials T's
// endpoints at once, in parallel, and at most one PROBE source per family
// (§9.5 step 4), then waits answerWait for a handshake.
func (d *dialer) viaRelay(r *race, relay kad.Contact, id kad.ID, eps []netip.AddrPort) (*protocol.Session, bool, error) {
	var random [8]byte
	rand.Read(random[:])
	nonce := binary.BigEndian.Uint64(random[:])
	var probes <-chan transport.Probe
	if d.expect != nil {
		inbox, done, ok := d.expect(nonce)
		if ok {
			probes = inbox
			defer done()
		}
	}
	type answer struct {
		eps []netip.AddrPort
		err error
	}
	answers := make(chan answer, 1)
	go func() {
		got, err := d.punch(r.ctx, relay, id, nonce)
		answers <- answer{got, err}
	}()
	probed := map[bool]bool{}
	var targets []netip.AddrPort
	onProbe := func(p transport.Probe) {
		src := p.Source
		if !endpoint.Allowed(src, d.named) || probed[src.Addr().Is6()] || slices.Contains(targets, src) || slices.Contains(eps, src) {
			return
		}
		probed[src.Addr().Is6()] = true
		r.start(src, 0)
	}
	var window <-chan time.Time
	var deadline <-chan time.Time
	for {
		select {
		case s := <-r.won:
			return s, deadline != nil, nil
		case p := <-probes:
			onProbe(p)
		case <-window:
			probes, window = nil, nil
		case <-deadline:
			return nil, true, nil
		case a := <-answers:
			answers = nil
			if a.err != nil {
				return nil, false, a.err
			}
			targets = a.eps
			slices.SortStableFunc(targets, func(x, y netip.AddrPort) int {
				switch {
				case x.Addr().Is6() == y.Addr().Is6():
					return 0
				case x.Addr().Is6():
					return -1
				}
				return 1
			})
			for _, ep := range targets {
				r.restart(ep)
			}
			w := time.NewTimer(d.timing.probeWindow)
			defer w.Stop()
			window = w.C
			dl := time.NewTimer(d.timing.answerWait)
			defer dl.Stop()
			deadline = dl.C
		case <-r.ctx.Done():
			select {
			case s := <-r.won:
				return s, deadline != nil, nil
			default:
			}
			return nil, deadline != nil, context.Cause(r.ctx)
		}
	}
}
