package nat

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

type rateKey struct {
	role byte
	host netip.Prefix
}

type ratePeriod struct {
	start time.Time
	count uint8
}

type pendingProbe struct {
	ipv6  bool
	inbox chan transport.Probe
}

// ReachTester implements the three roles of a direct ReachTest (§9.3).
// Applications still decide whether the returned observations establish openness.
type ReachTester struct {
	tr      *transport.Transport
	named   bool
	table   func(bool) *kad.Table
	connect func(context.Context, kad.Contact) (*protocol.Session, error)

	mu      sync.Mutex
	pending map[uint64]pendingProbe
	rates   map[rateKey]ratePeriod
}

func NewReachTester(ctx context.Context, tr *transport.Transport, named bool, table func(bool) *kad.Table, connect func(context.Context, kad.Contact) (*protocol.Session, error)) *ReachTester {
	r := &ReachTester{tr: tr, named: named, table: table, connect: connect, pending: make(map[uint64]pendingProbe),
		rates: make(map[rateKey]ratePeriod)}
	go r.dispatch(ctx)
	return r
}

func (r *ReachTester) dispatch(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case probe := <-r.tr.Probes():
			if !endpoint.Allowed(probe.Source, r.named) {
				continue
			}
			r.mu.Lock()
			if pending, ok := r.pending[probe.Nonce]; ok && pending.ipv6 == probe.Source.Addr().Is6() {
				select {
				case pending.inbox <- probe:
				default:
				}
			}
			r.mu.Unlock()
		}
	}
}

// Ask requests a direct reachability test from an authenticated outgoing peer.
// A matching PROBE is evidence from the named source, before openness checks.
func (r *ReachTester) Ask(ctx context.Context, peer *protocol.Session) (bool, netip.AddrPort, error) {
	if !peer.Initiated() {
		return false, netip.AddrPort{}, protocol.ErrUnsupported
	}
	remote, err := endpoint.UDP(peer.RemoteAddr())
	if err != nil {
		return false, netip.AddrPort{}, err
	}
	var random [8]byte
	rand.Read(random[:])
	nonce := binary.BigEndian.Uint64(random[:])
	inbox := make(chan transport.Probe, 1)
	r.mu.Lock()
	if _, exists := r.pending[nonce]; exists || len(r.pending) >= 128 {
		r.mu.Unlock()
		return false, netip.AddrPort{}, &protocol.RemoteError{Code: wire.Error_BUSY}
	}
	r.pending[nonce] = pendingProbe{remote.Addr().Is6(), inbox}
	r.mu.Unlock()
	defer func() { r.mu.Lock(); delete(r.pending, nonce); r.mu.Unlock() }()

	reply := new(wire.ReachTest)
	requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err = peer.Request(requestCtx, &wire.ReachTest{Nonce: nonce}, reply, false)
	cancel()
	if reply.TargetId != nil || reply.TargetEp != nil || reply.Nonce != 0 {
		return false, netip.AddrPort{}, protocol.ErrMalformed
	}
	var source netip.AddrPort
	if err != nil {
		select {
		case probe := <-inbox:
			source = probe.Source
		default:
		}
		return false, source, err
	}
	if !reply.Ok {
		return false, netip.AddrPort{}, nil
	}
	wait, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	select {
	case probe := <-inbox:
		return true, probe.Source, nil
	case <-wait.Done():
		return true, netip.AddrPort{}, context.Cause(wait)
	}
}

// Handle processes a direct request from an asker or a request forwarded to a prober.
func (r *ReachTester) Handle(ctx context.Context, session *protocol.Session, frame protocol.Frame) (proto.Message, error) {
	request := new(wire.ReachTest)
	if err := frame.Decode(request); err != nil {
		return nil, err
	}
	peer, err := endpoint.UDP(session.RemoteAddr())
	if err != nil || !endpoint.Allowed(peer, r.named) || session.Initiated() {
		return nil, &protocol.RemoteError{Code: wire.Error_DENIED}
	}
	if request.Ok || (len(request.TargetId) == 0) != (len(request.TargetEp) == 0) {
		return nil, protocol.ErrMalformed
	}
	if len(request.TargetId) != 0 {
		return r.forwarded(request, peer)
	}
	return r.fromAsker(ctx, session, request, peer)
}

func (r *ReachTester) forwarded(request *wire.ReachTest, peer netip.AddrPort) (*wire.ReachTest, error) {
	target, err := endpoint.Parse(request.TargetEp)
	if len(request.TargetId) != 16 || err != nil {
		return nil, protocol.ErrMalformed
	}
	if target.Addr().Is6() != peer.Addr().Is6() || !endpoint.Allowed(target, r.named) {
		return &wire.ReachTest{}, nil
	}
	if !r.allow(rateKey{'a', r.host(peer.Addr())}, 4,
		rateKey{'t', r.host(target.Addr())}, 2) {
		return nil, &protocol.RemoteError{Code: wire.Error_BUSY, RetryAfter: time.Minute}
	}
	err = r.tr.SendProbe(target, kad.ID(request.TargetId), request.Nonce)
	return &wire.ReachTest{Ok: err == nil}, nil
}

func (r *ReachTester) fromAsker(ctx context.Context, session *protocol.Session, request *wire.ReachTest, peer netip.AddrPort) (*wire.ReachTest, error) {
	if !r.allow(rateKey{'q', r.host(peer.Addr())}, 1, rateKey{}, 0) {
		return nil, &protocol.RemoteError{Code: wire.Error_BUSY, RetryAfter: time.Minute}
	}
	asker := session.PeerNodeID()
	forwarded := &wire.ReachTest{TargetId: asker[:], TargetEp: endpoint.Append(nil, peer), Nonce: request.Nonce}
	tried := 0
	for _, prober := range r.table(peer.Addr().Is6()).Closest(asker, 16) {
		if prober.ID == asker || r.host(prober.Endpoint.Addr()) == r.host(peer.Addr()) {
			continue
		}
		attempt, stop := context.WithTimeout(ctx, 3*time.Second)
		s, err := r.connect(attempt, prober)
		if err == nil {
			reply := new(wire.ReachTest)
			err = s.Request(attempt, forwarded, reply, false)
			if err == nil && reply.Ok && len(reply.TargetId) == 0 && len(reply.TargetEp) == 0 && reply.Nonce == 0 {
				stop()
				return &wire.ReachTest{Ok: true}, nil
			}
		}
		stop()
		tried++
		if tried == 3 || ctx.Err() != nil {
			break
		}
	}
	return &wire.ReachTest{}, nil
}

func (r *ReachTester) host(ip netip.Addr) netip.Prefix {
	prefix := 32
	if ip.Is6() {
		prefix = 64
		if r.named && endpoint.Private(ip) {
			prefix = 128
		}
	}
	return netip.PrefixFrom(ip, prefix).Masked()
}

func (r *ReachTester) allow(first rateKey, firstLimit uint8, second rateKey, secondLimit uint8) bool {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, period := range r.rates {
		if now.Sub(period.start) >= time.Minute {
			delete(r.rates, key)
		}
	}
	if len(r.rates) >= 8192 || r.rates[first].count >= firstLimit ||
		secondLimit != 0 && r.rates[second].count >= secondLimit {
		return false
	}
	global := rateKey{role: 'g'}
	if secondLimit != 0 && r.rates[global].count >= 128 {
		return false
	}
	r.charge(first, now)
	if secondLimit != 0 {
		r.charge(second, now)
		r.charge(global, now)
	}
	return true
}
func (r *ReachTester) charge(key rateKey, now time.Time) {
	p := r.rates[key]
	if p.start.IsZero() {
		p.start = now
	}
	p.count++
	r.rates[key] = p
}
