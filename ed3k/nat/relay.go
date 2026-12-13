package nat

import (
	"context"
	"crypto/rand"
	"encoding/binary"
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

const relayCapacity = 32

type reservation struct {
	session *protocol.Session
	address netip.AddrPort
}
type relayRate struct {
	id   kad.ID
	host netip.Prefix
	task byte
}

// RelayService forwards authenticated rendezvous signalling. The transport
// established after a punch runs directly between the endpoints.
type RelayService struct {
	tr           *transport.Transport
	observe      *Observer
	named, serve bool
	mu           sync.Mutex
	held         map[kad.ID][]reservation
	reserved     map[*protocol.Session]context.CancelFunc
	rates        map[relayRate]ratePeriod
}

func NewRelayService(tr *transport.Transport, observe *Observer, named, serve bool) *RelayService {
	return &RelayService{tr: tr, observe: observe, named: named, serve: serve, held: make(map[kad.ID][]reservation),
		reserved: make(map[*protocol.Session]context.CancelFunc), rates: make(map[relayRate]ratePeriod)}
}

func (r *RelayService) Available() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.serve && len(r.held) < relayCapacity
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
	if !r.serve {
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
		return &wire.Relay{Ttl: 30}, nil
	}
	if len(known) == 0 && len(r.held) >= relayCapacity ||
		slices.ContainsFunc(known, func(x reservation) bool { return x.address.Addr().Is6() == remote.Addr().Is6() }) ||
		!r.reservationAllowedLocked(remote.Addr()) {
		return nil, &protocol.RemoteError{Code: wire.Error_BUSY, RetryAfter: 30 * time.Minute}
	}
	r.held[id] = append(known, reservation{s, remote})
	context.AfterFunc(s.Context(), func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.removeLocked(id, s)
	})
	return &wire.Relay{Ttl: 30}, nil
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
	if r.named && endpoint.Private(ip) {
		return true
	}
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

// Reserve holds a slot on a verified relay and sends the selective keepalive.
func (r *RelayService) Reserve(ctx context.Context, s *protocol.Session) error {
	hello := s.PeerHello()
	if !s.Initiated() || hello.Caps&2 == 0 || hello.Nat != 1 {
		return protocol.ErrUnsupported
	}
	r.mu.Lock()
	if r.reserved[s] != nil {
		r.mu.Unlock()
		return nil
	}
	keep, stop := context.WithCancel(s.Context())
	r.reserved[s] = stop
	r.mu.Unlock()
	reply := new(wire.Relay)
	err := s.Request(ctx, &wire.Relay{Reserve: true}, reply, false)
	if err == nil && (reply.Ttl == 0 || reply.Ttl > 300 || reply.Ttl > 30 && hello.Caps&4 == 0) {
		err = protocol.ErrMalformed
	}
	if err != nil {
		r.mu.Lock()
		delete(r.reserved, s)
		r.mu.Unlock()
		stop()
		return err
	}
	go func() {
		interval := func() time.Duration {
			if hello.Caps&4 != 0 && reply.Ttl >= 120 {
				return time.Duration(54000+mathrand.IntN(12001)) * time.Millisecond
			}
			return 20 * time.Second
		}
		ticker := time.NewTicker(interval())
		defer ticker.Stop()
		defer func() { r.mu.Lock(); delete(r.reserved, s); r.mu.Unlock(); stop() }()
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
	if !r.serve {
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
	reply := &wire.Punch{PeerId: slices.Clone(p.PeerId)}
	now := time.Now()
	remote, _ := endpoint.UDP(s.RemoteAddr())
	for _, destination := range r.endpoints(p) {
		isV6 := destination.Addr().Is6()
		seen := uint32(1)
		if isV6 {
			seen = 2
		}
		local := r.observe.State(isV6, now)
		advertise := local.Endpoint
		if !advertise.IsValid() && remote.IsValid() && remote.Addr().Is6() == isV6 {
			advertise, _ = endpoint.Parse(s.PeerHello().Observed)
		}
		if !endpoint.Allowed(advertise, r.named) || advertise.Addr().Is6() != isV6 ||
			(p.Seen == seen && p.Nat == uint32(Symmetric) && local.Class == Symmetric) {
			continue
		}
		if !r.limit(relayRate{task: 'p'}, 30, relayRate{host: r.host(destination.Addr()), task: 'h'}, 3) {
			continue
		}
		if isV6 {
			reply.Ep6 = endpoint.Append(nil, advertise)
		} else {
			reply.Ep4 = endpoint.Append(nil, advertise)
		}
		if remote.IsValid() && remote.Addr().Is6() == isV6 {
			reply.Nat = uint32(local.Class)
		}
		count := 25
		if p.Seen != seen {
			count = 3
		}
		go r.probeUntil(s.Context(), destination, kad.ID(p.PeerId), p.Nonce, count)
	}
	return reply, nil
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

// Punch asks one relay to introduce target and returns its usable endpoints,
// preferring IPv6. The caller authenticates target on the ensuing direct dial.
func (r *RelayService) Punch(ctx context.Context, s *protocol.Session, target kad.ID) ([]netip.AddrPort, error) {
	request := &wire.Punch{PeerId: target[:]}
	var nonce [8]byte
	rand.Read(nonce[:])
	request.Nonce = binary.BigEndian.Uint64(nonce[:])
	remote, err := endpoint.UDP(s.RemoteAddr())
	if err != nil {
		return nil, err
	}
	for _, v6 := range []bool{false, true} {
		local := r.observe.State(v6, time.Now())
		ep := local.Endpoint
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
			request.Nat = uint32(local.Class)
		}
	}
	reply := new(wire.Punch)
	wait, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	if err := s.Request(wait, request, reply, false); err != nil {
		return nil, err
	}
	if len(reply.PeerId) != 16 || kad.ID(reply.PeerId) != target || (reply.Seen != 1 && reply.Seen != 2) || !validPunchFields(reply) {
		return nil, protocol.ErrMalformed
	}
	var candidates []netip.AddrPort
	for _, ep := range r.endpoints(reply) {
		v6 := ep.Addr().Is6()
		if v6 && len(request.Ep6) == 0 || !v6 && len(request.Ep4) == 0 {
			continue
		}
		if (reply.Seen == 2) == v6 && reply.Nat == uint32(Symmetric) && r.observe.State(v6, time.Now()).Class == Symmetric {
			continue
		}
		candidates = append(candidates, ep)
	}
	return candidates, nil
}

func (r *RelayService) limit(a relayRate, maxA uint8, b relayRate, maxB uint8) bool {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, p := range r.rates {
		if now.Sub(p.start) >= time.Minute {
			delete(r.rates, key)
		}
	}
	if len(r.rates) >= 8192 || r.rates[a].count >= maxA || maxB != 0 && r.rates[b].count >= maxB {
		return false
	}
	r.charge(a, now)
	if maxB != 0 {
		r.charge(b, now)
	}
	return true
}
func (r *RelayService) charge(key relayRate, now time.Time) {
	p := r.rates[key]
	if p.start.IsZero() {
		p.start = now
	}
	p.count++
	r.rates[key] = p
}
