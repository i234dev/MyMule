package nat

import (
	"context"
	"sync"

	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/transport"
)

// ProbeInbox hands each PROBE datagram to whoever expects its nonce: the
// asker of a ReachTest (§9.3) or the initiator of a punch (§9.5 step 4).
// A PROBE with a nonce nobody expects is ignored.
type ProbeInbox struct {
	named   bool
	mu      sync.Mutex
	pending map[uint64]chan transport.Probe
}

// NewProbeInbox reads probes until ctx ends.
func NewProbeInbox(ctx context.Context, probes <-chan transport.Probe, named bool) *ProbeInbox {
	b := &ProbeInbox{named: named, pending: make(map[uint64]chan transport.Probe)}
	if probes != nil {
		go b.run(ctx, probes)
	}
	return b
}

func (b *ProbeInbox) run(ctx context.Context, probes <-chan transport.Probe) {
	for {
		select {
		case <-ctx.Done():
			return
		case probe := <-probes:
			b.Deliver(probe)
		}
	}
}

// Deliver passes one PROBE to the waiter of its nonce, if any.
func (b *ProbeInbox) Deliver(probe transport.Probe) {
	if !endpoint.Allowed(probe.Source, b.named) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if inbox := b.pending[probe.Nonce]; inbox != nil {
		select {
		case inbox <- probe:
		default:
		}
	}
}

// Expect registers nonce. The returned function ends the wait; ok is false
// when the nonce is in use or too many waits are pending.
func (b *ProbeInbox) Expect(nonce uint64, buffer int) (<-chan transport.Probe, func(), bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, exists := b.pending[nonce]; exists || len(b.pending) >= 256 {
		return nil, func() {}, false
	}
	inbox := make(chan transport.Probe, max(1, buffer))
	b.pending[nonce] = inbox
	return inbox, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.pending[nonce] == inbox {
			delete(b.pending, nonce)
		}
	}, true
}
