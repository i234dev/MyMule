package nat

import (
	"context"
	"errors"
	mathrand "math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

const (
	relayCapacity  = 32
	slotsPerLeaf   = 4  // connections holding one leaf's slot
	punchProbes    = 50 // §9.5 Who may ask: PROBEs per punch
	unseenProbes   = 3  // §9.5 step 3: PROBEs to an endpoint seen does not mark
	punchesPerMin  = 30
	punchesPerHost = 3
)

// ErrDeclined is a Punch answer leaving no endpoint I can dial: T declined
// every family, or the families left are ones I cannot dial (§9.5 Class and
// family).
var ErrDeclined = errors.New("ed3k nat: punch declined")

type reservation struct {
	session *protocol.Session
	address netip.AddrPort
}

// leafReservation is a reservation this node holds as a leaf; confirmed
// once the relay answered it.
type leafReservation struct {
	stop      context.CancelFunc
	confirmed bool
}

type relayRate struct {
	id   kad.ID
	host netip.Prefix
	task byte
}

// RelayService forwards authenticated rendezvous signalling. The transport
// established after a punch runs directly between the endpoints.
type RelayService struct {
	tr        *transport.Transport
	observe   *Observer
	named     bool
	serve     func() bool
	advertise func(ipv6 bool) netip.AddrPort
	mu        sync.Mutex
	held      map[kad.ID][]reservation
	reserved  map[*protocol.Session]*leafReservation
	rates     rateWindow[relayRate]
	punches   ratePeriod // punches T starts per minute, never evicted

	// Index: this node is an index node, whose connections idle 300 s
	// (§11): its relay answers that ttl. Set before use.
	Index bool
	// LongIdle reports a relay the node dials with the index idle timeout
	// of 300 s (§11 Keepalive); a leaf PINGs a reservation there every
	// 60 s ±10 % instead of every 20 s. Set before use.
	LongIdle func(kad.ID) bool
	// OnLost is called when a reservation's connection ends, so the leaf
	// replaces it at once (§9.4). Set before use.
	OnLost func()
}

// NewRelayService serves relay reservations while serve reports true (a
// ROUTER, or an index node offering relays, §9.4, §11). advertise returns the
// node's advertised endpoint in a family (§9.2), invalid when it has none.
func NewRelayService(tr *transport.Transport, observe *Observer, named bool, serve func() bool, advertise func(ipv6 bool) netip.AddrPort) *RelayService {
	return &RelayService{tr: tr, observe: observe, named: named, serve: serve, advertise: advertise, held: make(map[kad.ID][]reservation),
		reserved: make(map[*protocol.Session]*leafReservation), rates: newRateWindow[relayRate](8192)}
}

// Available reports a free relay slot while the service is offered.
func (r *RelayService) Available() bool {
	if !r.serve() {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.held) < relayCapacity
}

func (r *RelayService) Handle(ctx context.Context, s *protocol.Session, frame protocol.Frame) (proto.Message, error) {
	switch frame.Type {
	case protocol.TypeRelay:
		request := new(wire.Relay)
		if err := frame.Decode(request); err != nil {
			return nil, err
		}
		return r.handleReserve(s, request)
	case protocol.TypePunch:
		request := new(wire.Punch)
		if err := frame.Decode(request); err != nil {
			return nil, err
		}
		if len(request.PeerId) != 16 || request.Seen > 2 || !validPunchFields(request) {
			return nil, protocol.ErrMalformed
		}
		if request.Seen == 0 {
			return r.forward(ctx, s, request)
		}
		return r.receivePunch(s, request)
	default:
		return nil, protocol.ErrUnsupported
	}
}

func validPunchFields(p *wire.Punch) bool {
	return (len(p.Ep4) == 0 || len(p.Ep4) == 6) && (len(p.Ep6) == 0 || len(p.Ep6) == 18)
}

func (r *RelayService) handleReserve(s *protocol.Session, request *wire.Relay) (*wire.Relay, error) {
	if !r.serve() {
		return nil, protocol.ErrUnsupported
	}
	remote, err := endpoint.UDP(s.RemoteAddr())
	if err != nil || !endpoint.Allowed(remote, r.named) {
		return nil, &protocol.RemoteError{Code: wire.Error_DENIED}
	}
	id := s.PeerNodeID()
	r.mu.Lock()
	defer r.mu.Unlock()
	known := r.held[id]
	index := slices.IndexFunc(known, func(x reservation) bool { return x.session == s })
	if !request.Reserve {
		r.removeLocked(id, s)
		return &wire.Relay{}, nil
	}
	if index >= 0 {
		return &wire.Relay{Ttl: r.ttl()}, nil
	}
	// One slot per leaf node ID, held by all its connections (§9.4). A leaf
	// moving its reservation off a losing duplicate connection keeps the
	// slot without a limit check: same family, same host.
	moving := slices.ContainsFunc(known, func(x reservation) bool {
		return x.address.Addr().Is6() == remote.Addr().Is6() && r.host(x.address.Addr()) == r.host(remote.Addr())
	})
	if len(known) == 0 && len(r.held) >= relayCapacity || !moving && !r.reservationAllowedLocked(remote.Addr()) {
		return nil, &protocol.RemoteError{Code: wire.Error_BUSY, RetryAfter: 30 * time.Minute}
	}
	known = slices.DeleteFunc(known, func(x reservation) bool { return x.session.Context().Err() != nil })
	if len(known) >= slotsPerLeaf {
		known = known[1:]
	}
	r.held[id] = append(known, reservation{s, remote})
	context.AfterFunc(s.Context(), func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.removeLocked(id, s)
	})
	return &wire.Relay{Ttl: r.ttl()}, nil
}

// ttl is the time the relay keeps a slot without traffic: its idle timeout
// (§9.4, §4.1; 300 s at an index node, §11).
func (r *RelayService) ttl() uint32 {
	if r.Index {
		return 300
	}
	return 30
}

func (r *RelayService) removeLocked(id kad.ID, s *protocol.Session) {
	known := slices.DeleteFunc(r.held[id], func(x reservation) bool { return x.session == s })
	if len(known) == 0 {
		delete(r.held, id)
	} else {
		r.held[id] = known
	}
}

func (r *RelayService) reservationAllowedLocked(ip netip.Addr) bool {
	// In a named network a private address is its own host, site and
	// block: only the host limit binds (§9.2).
	private := r.named && endpoint.Private(ip)
	siteBits, blockBits := 24, 16
	if ip.Is6() {
		siteBits, blockBits = 48, 32
	}
	host := r.host(ip)
	site := netip.PrefixFrom(ip, siteBits).Masked()
	block := netip.PrefixFrom(ip, blockBits).Masked()
	h, s, b := 0, 0, 0
	for _, entries := range r.held {
		for _, entry := range entries {
			addr, err := endpoint.UDP(entry.session.RemoteAddr())
			if err != nil {
				continue
			}
			p := addr.Addr()
			if host.Contains(p) {
				h++
			}
			if site.Contains(p) {
				s++
			}
			if block.Contains(p) {
				b++
			}
		}
	}
	if private {
		return h < 2
	}
	return h < 2 && s < 4 && b < relayCapacity/2
}

func (r *RelayService) host(ip netip.Addr) netip.Prefix {
	bits := 32
	if ip.Is6() {
		bits = 64
		if r.named && endpoint.Private(ip) {
			bits = 128
		}
	}
	return netip.PrefixFrom(ip, bits).Masked()
}

// Reserve holds a slot on a relay whose Hello shows RELAY and nat = 1 and
// sends the selective keepalive. The connection may be either side's: one
// connection per family carries the requests of both (§4.6); listing the
// relay still needs a connection the node opened (§9.4 Listing).
func (r *RelayService) Reserve(ctx context.Context, s *protocol.Session) error {
	hello := s.PeerHello()
	if hello.Caps&2 == 0 || hello.Nat != 1 {
		return protocol.ErrUnsupported
	}
	return r.reserve(ctx, s)
}

// Sessions lists the live connections over which this node holds a
// confirmed reservation as a leaf at the relay id: one slot per leaf, held
// by all of them (§9.4 One slot per leaf).
func (r *RelayService) Sessions(id kad.ID) []*protocol.Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*protocol.Session
	for s, held := range r.reserved {
		if held.confirmed && s.Context().Err() == nil && kad.ID(s.PeerNodeID()) == id {
			out = append(out, s)
		}
	}
	return out
}

// Move repeats Relay{reserve} on the connection kept when the one holding
// the reservation lost to a duplicate (§4.6, §9.4 One slot per leaf). The
// relay keeps the slot; its Hello may show RELAY cleared while full.
func (r *RelayService) Move(ctx context.Context, s *protocol.Session) error {
	return r.reserve(ctx, s)
}

func (r *RelayService) reserve(ctx context.Context, s *protocol.Session) error {
	hello := s.PeerHello()
	r.mu.Lock()
	if r.reserved[s] != nil {
		r.mu.Unlock()
		return nil
	}
	keep, stop := context.WithCancel(s.Context())
	held := &leafReservation{stop: stop}
	r.reserved[s] = held
	r.mu.Unlock()
	reply := new(wire.Relay)
	err := s.Request(ctx, &wire.Relay{Reserve: true}, reply, false)
	// ttl is informational (§9.4): only a slot of 0 s is no reservation.
	if err == nil && reply.Ttl == 0 {
		err = protocol.ErrMalformed
	}
	if err != nil {
		r.mu.Lock()
		delete(r.reserved, s)
		r.mu.Unlock()
		stop()
		return err
	}
	r.mu.Lock()
	held.confirmed = true
	r.mu.Unlock()
	// At an index node the connection idles 300 s when the node dialled
	// it as one (§11 Keepalive): PING every 60 s ±10 %, else every 20 s
	// (§4.1). The relay's ttl does not decide it (review N26).
	long := hello.Caps&4 != 0 && s.Initiated() && r.LongIdle != nil && r.LongIdle(kad.ID(s.PeerNodeID()))
	go func() {
		interval := func() time.Duration {
			if long {
				return time.Duration(54000+mathrand.IntN(12001)) * time.Millisecond
			}
			return 20 * time.Second
		}
		ticker := time.NewTicker(interval())
		defer ticker.Stop()
		defer func() {
			r.mu.Lock()
			delete(r.reserved, s)
			r.mu.Unlock()
			stop()
			if r.OnLost != nil && s.Context().Err() != nil {
				r.OnLost()
			}
		}()
		for {
			select {
			case <-keep.Done():
				return
			case <-ticker.C:
				s.Ping()
				ticker.Reset(interval())
			}
		}
	}()
	return nil
}

func (r *RelayService) forward(ctx context.Context, s *protocol.Session, p *wire.Punch) (*wire.Punch, error) {
	if !r.serve() {
		return nil, protocol.ErrUnsupported
	}
	observed, err := endpoint.UDP(s.RemoteAddr())
	if err != nil || !endpoint.Allowed(observed, r.named) {
		return nil, &protocol.RemoteError{Code: wire.Error_DENIED}
	}
	target := kad.ID(p.PeerId)
	r.mu.Lock()
	known := slices.Clone(r.held[target])
	r.mu.Unlock()
	if len(known) == 0 {
		return nil, &protocol.RemoteError{Code: wire.Error_NOT_FOUND}
	}
	if !r.limit(relayRate{id: target, task: 'l'}, 30, relayRate{id: target, host: r.host(observed.Addr()), task: 'i'}, 3) {
		return nil, &protocol.RemoteError{Code: wire.Error_BUSY, RetryAfter: time.Minute}
	}
	id := s.PeerNodeID()
	p.PeerId = id[:]
	rewriteObserved(p, observed)
	wait, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	for i := len(known) - 1; i >= 0; i-- {
		relayTarget := known[i].session
		if relayTarget.Context().Err() != nil {
			continue
		}
		reply := new(wire.Punch)
		if err := relayTarget.Request(wait, p, reply, false); err != nil {
			var remote *protocol.RemoteError
			if errors.As(err, &remote) {
				return nil, remote
			}
			if wait.Err() != nil {
				break
			}
			continue
		}
		if len(reply.PeerId) != 16 || kad.ID(reply.PeerId) != id || !validPunchFields(reply) || reply.Seen != 0 {
			return nil, protocol.ErrMalformed
		}
		endpointAtRelay, err := endpoint.UDP(relayTarget.RemoteAddr())
		if err != nil || !endpoint.Allowed(endpointAtRelay, r.named) {
			break
		}
		reply.PeerId = target[:]
		rewriteObserved(reply, endpointAtRelay)
		return reply, nil
	}
	return nil, &protocol.RemoteError{Code: wire.Error_BUSY}
}

func rewriteObserved(message *wire.Punch, observed netip.AddrPort) {
	if observed.Addr().Is6() {
		message.Seen = 2
		if len(message.Ep6) != 0 {
			message.Ep6 = endpoint.Append(nil, observed)
		}
	} else {
		message.Seen = 1
		if len(message.Ep4) != 0 {
			message.Ep4 = endpoint.Append(nil, observed)
		}
	}
}

func (r *RelayService) receivePunch(s *protocol.Session, p *wire.Punch) (*wire.Punch, error) {
	r.mu.Lock()
	reserved := r.reserved[s] != nil
	r.mu.Unlock()
	if !reserved {
		return nil, &protocol.RemoteError{Code: wire.Error_DENIED}
	}
	remote, _ := endpoint.UDP(s.RemoteAddr())
	reply, targets := r.punchAnswer(p, remote, s.PeerHello().Observed, time.Now())
	if len(targets) == 0 {
		return reply, nil // declined: no endpoint
	}
	if err := r.admitPunch(p, targets); err != nil {
		return nil, err
	}
	for _, target := range targets {
		go r.probeUntil(s.Context(), target.ep, kad.ID(p.PeerId), p.Nonce, target.count)
	}
	return reply, nil
}

type probeTarget struct {
	ep    netip.AddrPort
	seen  bool
	count int
}

// punchAnswer builds T's answer and the endpoints of I to probe: families
// both share that T does not decline (§9.5 step 3, Class and family).
// relay is the reservation connection's remote address, observed the relay
// Hello's observed endpoint.
func (r *RelayService) punchAnswer(p *wire.Punch, relay netip.AddrPort, observed []byte, now time.Time) (*wire.Punch, []probeTarget) {
	reply := &wire.Punch{PeerId: slices.Clone(p.PeerId)}
	var targets []probeTarget
	for _, destination := range r.endpoints(p) {
		isV6 := destination.Addr().Is6()
		seen := uint32(1)
		if isV6 {
			seen = 2
		}
		local := r.observe.State(isV6, now)
		advertise := r.advertise(isV6)
		if !advertise.IsValid() && relay.IsValid() && relay.Addr().Is6() == isV6 {
			advertise, _ = endpoint.Parse(observed)
		}
		if !endpoint.Allowed(advertise, r.named) || advertise.Addr().Is6() != isV6 ||
			(p.Seen == seen && p.Nat == uint32(Symmetric) && local.Class == Symmetric) {
			continue
		}
		if isV6 {
			reply.Ep6 = endpoint.Append(nil, advertise)
		} else {
			reply.Ep4 = endpoint.Append(nil, advertise)
		}
		if relay.IsValid() && relay.Addr().Is6() == isV6 {
			reply.Nat = uint32(local.Class)
		}
		targets = append(targets, probeTarget{ep: destination, seen: p.Seen == seen})
	}
	for i := range targets {
		targets[i].count = punchProbes / len(targets)
		if !targets[i].seen {
			targets[i].count = min(targets[i].count, unseenProbes)
		}
	}
	return reply, targets
}

// admitPunch charges one punch, not one per endpoint, against T's limits
// (§9.5 Who may ask). The host is I's endpoint the relay observed, or I's
// claimed one if it sent none there. Over a limit the answer is BUSY, not a
// declining Punch, so I does not mark T unreachable.
func (r *RelayService) admitPunch(p *wire.Punch, targets []probeTarget) error {
	host := targets[0].ep
	for _, target := range targets {
		if target.seen {
			host = target.ep
		}
	}
	if !r.admitPunchLimits(r.host(host.Addr())) {
		return &protocol.RemoteError{Code: wire.Error_BUSY, RetryAfter: time.Minute}
	}
	return nil
}

func (r *RelayService) probeUntil(ctx context.Context, ep netip.AddrPort, target kad.ID, nonce uint64, count int) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for range count {
		if ctx.Err() != nil || !r.limit(relayRate{host: r.host(ep.Addr()), task: 'u'}, 100, relayRate{}, 0) {
			return
		}
		if err := r.tr.SendProbe(ep, target, nonce); err != nil {
			return
		}
		t := time.NewTimer(time.Duration(100+mathrand.IntN(201)) * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

func (r *RelayService) endpoints(p *wire.Punch) []netip.AddrPort {
	var result []netip.AddrPort
	for i, raw := range [][]byte{p.Ep6, p.Ep4} {
		addr, err := endpoint.Parse(raw)
		if err == nil && addr.Addr().Is6() == (i == 0) && endpoint.Allowed(addr, r.named) {
			result = append(result, addr)
		}
	}
	return result
}

// Punch asks one relay to introduce target with the caller's fresh nonce and
// returns target's endpoints I can dial, IPv6 first. The caller registers
// nonce for PROBEs before calling and authenticates target on the direct
// dial. ErrDeclined: the answer leaves no family to try.
func (r *RelayService) Punch(ctx context.Context, s *protocol.Session, target kad.ID, nonce uint64) ([]netip.AddrPort, error) {
	request := &wire.Punch{PeerId: target[:], Nonce: nonce}
	remote, err := endpoint.UDP(s.RemoteAddr())
	if err != nil {
		return nil, err
	}
	for _, v6 := range []bool{false, true} {
		ep := r.advertise(v6)
		if !ep.IsValid() && v6 == remote.Addr().Is6() {
			ep, _ = endpoint.Parse(s.PeerHello().Observed)
		}
		if !endpoint.Allowed(ep, r.named) || ep.Addr().Is6() != v6 {
			continue
		}
		if v6 {
			request.Ep6 = endpoint.Append(nil, ep)
		} else {
			request.Ep4 = endpoint.Append(nil, ep)
		}
		if v6 == remote.Addr().Is6() {
			request.Nat = uint32(r.observe.State(v6, time.Now()).Class)
		}
	}
	reply := new(wire.Punch)
	wait, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	if err := s.Request(wait, request, reply, false); err != nil {
		return nil, err
	}
	return r.punchCandidates(request, reply, target, time.Now())
}

func (r *RelayService) punchCandidates(request, reply *wire.Punch, target kad.ID, now time.Time) ([]netip.AddrPort, error) {
	if len(reply.PeerId) != 16 || kad.ID(reply.PeerId) != target || (reply.Seen != 1 && reply.Seen != 2) || !validPunchFields(reply) {
		return nil, protocol.ErrMalformed
	}
	var candidates []netip.AddrPort
	for _, ep := range r.endpoints(reply) {
		v6 := ep.Addr().Is6()
		if v6 && len(request.Ep6) == 0 || !v6 && len(request.Ep4) == 0 {
			continue
		}
		if (reply.Seen == 2) == v6 && reply.Nat == uint32(Symmetric) && r.observe.State(v6, now).Class == Symmetric {
			continue
		}
		candidates = append(candidates, ep)
	}
	if len(candidates) == 0 {
		return nil, ErrDeclined
	}
	return candidates, nil
}

func (r *RelayService) limit(a relayRate, maxA uint8, b relayRate, maxB uint8) bool {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rates.expire(now)
	if r.rates.count(a, now) >= maxA || maxB != 0 && r.rates.count(b, now) >= maxB {
		return false
	}
	r.rates.charge(a, now)
	if maxB != 0 {
		r.rates.charge(b, now)
	}
	return true
}

// admitPunchLimits charges one punch T starts (§9.5 Who may ask): 30 per
// minute in all, kept outside the evicting map, and 3 per minute towards
// one host address.
func (r *RelayService) admitPunchLimits(host netip.Prefix) bool {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rates.expire(now)
	if now.Sub(r.punches.start) >= time.Minute {
		r.punches = ratePeriod{start: now}
	}
	key := relayRate{host: host, task: 'h'}
	if r.punches.count >= punchesPerMin || r.rates.count(key, now) >= punchesPerHost {
		return false
	}
	r.punches.count++
	r.rates.charge(key, now)
	return true
}
