package nat

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	mathrand "math/rand/v2"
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

// ReachTester implements the three roles of a direct ReachTest (§9.3).
// Applications still decide whether the returned observations establish openness.
type ReachTester struct {
	tr      *transport.Transport
	inbox   *ProbeInbox
	named   bool
	table   func(bool) *kad.Table
	connect func(context.Context, kad.Contact) (*protocol.Session, error)

	mu     sync.Mutex
	rates  rateWindow[rateKey]
	global ratePeriod // forwarded requests probed per minute, never evicted
}

func NewReachTester(tr *transport.Transport, inbox *ProbeInbox, named bool, table func(bool) *kad.Table, connect func(context.Context, kad.Contact) (*protocol.Session, error)) *ReachTester {
	return &ReachTester{tr: tr, inbox: inbox, named: named, table: table, connect: connect,
		rates: newRateWindow[rateKey](8192)}
}

const (
	askerWait  = 10 * time.Second // §9.3 step 4: asker waits for A
	probeAfter = 5 * time.Second  // §9.3 step 5: PROBE counts until 5 s after the answer
)

// Ask requests a direct reachability test from an authenticated outgoing peer.
// asked reports that a prober was asked or a PROBE with the nonce arrived;
// source is the PROBE's source, before openness checks.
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
	inbox, done, ok := r.inbox.Expect(nonce, 4)
	if !ok {
		return false, netip.AddrPort{}, &protocol.RemoteError{Code: wire.Error_BUSY}
	}
	defer done()

	reply := new(wire.ReachTest)
	requestCtx, cancel := context.WithTimeout(ctx, askerWait)
	err = peer.Request(requestCtx, &wire.ReachTest{Nonce: nonce}, reply, false)
	cancel()
	if err == nil && (reply.TargetId != nil || reply.TargetEp != nil || reply.Nonce != 0) {
		err = protocol.ErrMalformed
	}
	// §9.3 step 5: a PROBE counts until 5 s after A's answer, whatever ok
	// says (B may probe and still look silent to A), or until 10 s after
	// the request when no answer came (review N19).
	var wait <-chan time.Time
	if err == nil {
		timer := time.NewTimer(probeAfter)
		defer timer.Stop()
		wait = timer.C
	}
	asked, source := probeResult(ctx, inbox, remote.Addr().Is6(), err == nil && reply.Ok, wait)
	if asked {
		return true, source, nil
	}
	return false, netip.AddrPort{}, err
}

// probeResult waits on wait (nil: no wait) for a PROBE of the tested family.
// A PROBE that arrived while A did not answer still counts: B may probe
// before answering, and the window then ends 10 s after the request (N11).
func probeResult(ctx context.Context, inbox <-chan transport.Probe, ipv6, ok bool, wait <-chan time.Time) (bool, netip.AddrPort) {
	for {
		var probe transport.Probe
		if wait == nil {
			select {
			case probe = <-inbox:
			default:
				return ok, netip.AddrPort{}
			}
		} else {
			select {
			case probe = <-inbox:
			case <-wait:
				return ok, netip.AddrPort{}
			case <-ctx.Done():
				return ok, netip.AddrPort{}
			}
		}
		if probe.Source.Addr().Is6() == ipv6 {
			return true, probe.Source
		}
	}
}

// Handle processes a direct request from an asker or a request forwarded to a prober.
func (r *ReachTester) Handle(ctx context.Context, session *protocol.Session, frame protocol.Frame) (proto.Message, error) {
	request := new(wire.ReachTest)
	if err := frame.Decode(request); err != nil {
		return nil, err
	}
	peer, err := endpoint.UDP(session.RemoteAddr())
	if err != nil || !endpoint.Allowed(peer, r.named) {
		return nil, &protocol.RemoteError{Code: wire.Error_DENIED}
	}
	if request.Ok || (len(request.TargetId) == 0) != (len(request.TargetEp) == 0) {
		return nil, protocol.ErrMalformed
	}
	if len(request.TargetId) != 0 {
		// A forwards on any connection to B, also one B opened: a
		// connection carries the requests of both sides (§4.6; review N27).
		return r.forwarded(request, peer)
	}
	// The asker asks on a connection it opened in the tested family
	// (§9.3 step 1): its observed endpoint is then its own mapping.
	if session.Initiated() {
		return nil, &protocol.RemoteError{Code: wire.Error_DENIED}
	}
	return r.fromAsker(ctx, session, request, peer)
}

func (r *ReachTester) forwarded(request *wire.ReachTest, peer netip.AddrPort) (*wire.ReachTest, error) {
	if len(request.TargetId) != 16 || len(request.TargetEp) != 6 && len(request.TargetEp) != 18 {
		return nil, protocol.ErrMalformed
	}
	// A target at a non-acceptable address is no layout error: B declines.
	target, err := endpoint.Parse(request.TargetEp)
	if err != nil || target.Addr().Is6() != peer.Addr().Is6() || !endpoint.Allowed(target, r.named) {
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
	for _, prober := range r.probers(peer.Addr().Is6()) {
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

// probers lists ROUTER contacts of the table at random. The contacts closest
// to the asker are the ones its own lookups dialled, whose PROBEs would not
// count (§9.3 step 5), so B is not chosen by distance to the asker.
func (r *ReachTester) probers(ipv6 bool) []kad.Contact {
	var target kad.ID
	rand.Read(target[:])
	contacts := r.table(ipv6).Closest(target, 32)
	mathrand.Shuffle(len(contacts), func(i, j int) { contacts[i], contacts[j] = contacts[j], contacts[i] })
	return contacts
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
	r.rates.expire(now)
	if now.Sub(r.global.start) >= time.Minute {
		r.global = ratePeriod{start: now}
	}
	if r.rates.count(first, now) >= firstLimit ||
		secondLimit != 0 && (r.rates.count(second, now) >= secondLimit || r.global.count >= 128) {
		return false
	}
	r.rates.charge(first, now)
	if secondLimit != 0 {
		r.rates.charge(second, now)
		r.global.count++
	}
	return true
}
