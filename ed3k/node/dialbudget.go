package node

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// Dial limits of extensions/ip-diversity.md §2.5 (Protocol.md §10.3 and
// Appendix A): connection attempts failed or still pending per hour, per
// file and address group, and per host over all files. Source records are
// unsigned, so these limits are what keeps false records from aiming
// searchers at a victim address (review D1).
const (
	dialWindow      = time.Hour
	dialFileHost    = 2
	dialFileSite    = 4
	dialFileBlock   = 8
	dialGlobalHost  = 8
	dialBudgetCap   = 16384           // attempts remembered at most; beyond, nothing more is dialled
	dialPendingWake = 1 * time.Minute // retry wait when only pending attempts block
)

// dialScope says what an attempt is made for: a file's sources, or a node
// (a slot offer's callback, a redial, a Punch asked for one node), which
// counts in the over-all-files row only (ip-diversity.md §2.5).
type dialScope struct {
	file   filehash.Digest
	isFile bool
}

func fileScope(root filehash.Digest) dialScope { return dialScope{file: root, isFile: true} }

// dialDeferred is the error of a dial left out because an address would
// exceed a limit: the address is kept and tried again from until on.
type dialDeferred struct {
	until time.Time
}

func (e *dialDeferred) Error() string {
	return fmt.Sprintf("ed3k: dial limit reached, address kept for a retry at %s", e.until.Format(time.TimeOnly))
}

// deferredUntil returns the earliest retry time any dialDeferred in err
// names, and whether there is one.
func deferredUntil(err error) (time.Time, bool) {
	var first time.Time
	var walk func(error)
	walk = func(err error) {
		switch e := err.(type) {
		case nil:
		case *dialDeferred:
			if first.IsZero() || e.until.Before(first) {
				first = e.until
			}
		case interface{ Unwrap() []error }:
			for _, inner := range e.Unwrap() {
				walk(inner)
			}
		case interface{ Unwrap() error }:
			walk(e.Unwrap())
		}
	}
	walk(err)
	return first, !first.IsZero()
}

type dialGroups struct {
	host, site, block netip.Prefix
}

func dialGroupsOf(a netip.Addr) dialGroups {
	a = a.Unmap()
	host, site, block := 32, 24, 16
	if a.Is6() {
		host, site, block = 64, 48, 32
	}
	return dialGroups{netip.PrefixFrom(a, host).Masked(), netip.PrefixFrom(a, site).Masked(), netip.PrefixFrom(a, block).Masked()}
}

// dialAttempt is one connection attempt to an address with an expected
// node ID. It counts while pending and, once failed, for an hour from its
// start; an attempt completing its handshake no longer counts. Callers
// dialling the same address and node ID at once share it: it counts once
// over all files and under each of their files (§2.5).
type dialAttempt struct {
	ep      netip.AddrPort
	id      kad.ID
	groups  dialGroups
	files   []filehash.Digest
	at      time.Time
	holders int
	pending bool
}

// dialBudget counts the attempts of one node.
type dialBudget struct {
	mu       sync.Mutex
	attempts []*dialAttempt
	// exemptPrivate: private addresses in a named network are exempt
	// from every limit (ip-diversity.md §1).
	exemptPrivate bool
	now           func() time.Time
}

// dialCharge is one caller's hold on an attempt; nil when nothing is
// counted (exempt address, no budget).
type dialCharge struct {
	b    *dialBudget
	a    *dialAttempt
	once sync.Once
}

func (b *dialBudget) clock() time.Time {
	if b.now != nil {
		return b.now()
	}
	return time.Now()
}

func (b *dialBudget) exempt(a netip.Addr) bool {
	return b.exemptPrivate && endpoint.Private(a.Unmap())
}

// pruneLocked forgets failed attempts older than the window.
func (b *dialBudget) pruneLocked(now time.Time) {
	b.attempts = slices.DeleteFunc(b.attempts, func(a *dialAttempt) bool {
		return !a.pending && !now.Before(a.at.Add(dialWindow))
	})
}

// overLocked reports whether one more attempt at g for scope exceeds a
// limit, and when the first counted attempt in an exceeded group stops
// counting. global is false when the attempt joins one already counted
// over all files.
func (b *dialBudget) overLocked(g dialGroups, scope dialScope, global bool, now time.Time) (bool, time.Time) {
	var host, site, block, all int
	for _, a := range b.attempts {
		if a.groups.host == g.host {
			all++
		}
		if scope.isFile && slices.Contains(a.files, scope.file) {
			if a.groups.host == g.host {
				host++
			}
			if a.groups.site == g.site {
				site++
			}
			if a.groups.block == g.block {
				block++
			}
		}
	}
	hostOver := scope.isFile && host >= dialFileHost || global && all >= dialGlobalHost
	siteOver := scope.isFile && site >= dialFileSite
	blockOver := scope.isFile && block >= dialFileBlock
	if !hostOver && !siteOver && !blockOver {
		return false, time.Time{}
	}
	var wake time.Time
	for _, a := range b.attempts {
		inFile := scope.isFile && slices.Contains(a.files, scope.file)
		blocks := hostOver && a.groups.host == g.host && (inFile || global && all >= dialGlobalHost) ||
			siteOver && inFile && a.groups.site == g.site ||
			blockOver && inFile && a.groups.block == g.block
		if !blocks {
			continue
		}
		t := a.at.Add(dialWindow)
		if a.pending {
			t = now.Add(dialPendingWake)
		}
		if wake.IsZero() || t.Before(wake) {
			wake = t
		}
	}
	if wake.IsZero() || wake.Before(now) {
		wake = now.Add(dialPendingWake)
	}
	return true, wake
}

// begin counts an attempt to ep expecting node id for scope. It returns
// nil and no error when nothing is counted, and a *dialDeferred when the
// address would exceed a limit: then it must not be dialled (§2.5).
func (b *dialBudget) begin(scope dialScope, ep netip.AddrPort, id kad.ID) (*dialCharge, error) {
	if b == nil || b.exempt(ep.Addr()) {
		return nil, nil
	}
	now := b.clock()
	g := dialGroupsOf(ep.Addr())
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(now)
	for _, a := range b.attempts {
		if !a.pending || a.ep != ep || a.id != id {
			continue
		}
		// The same dial for another caller: counted over all files once.
		if scope.isFile && !slices.Contains(a.files, scope.file) {
			if over, wake := b.overLocked(g, scope, false, now); over {
				return nil, &dialDeferred{wake}
			}
			a.files = append(a.files, scope.file)
		}
		a.holders++
		return &dialCharge{b: b, a: a}, nil
	}
	if over, wake := b.overLocked(g, scope, true, now); over {
		return nil, &dialDeferred{wake}
	}
	if len(b.attempts) >= dialBudgetCap {
		return nil, &dialDeferred{now.Add(dialPendingWake)}
	}
	a := &dialAttempt{ep: ep, id: id, groups: g, at: now, holders: 1, pending: true}
	if scope.isFile {
		a.files = []filehash.Digest{scope.file}
	}
	b.attempts = append(b.attempts, a)
	return &dialCharge{b: b, a: a}, nil
}

// failed counts an attempt that failed without being dialled under the
// budget: a Punch refused by a relay this node was already connected to
// (§2.5, Protocol.md §10.3). It is counted even beyond a limit.
func (b *dialBudget) failed(scope dialScope, ep netip.AddrPort, id kad.ID) {
	if b == nil || b.exempt(ep.Addr()) {
		return
	}
	now := b.clock()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(now)
	if len(b.attempts) >= dialBudgetCap {
		return
	}
	a := &dialAttempt{ep: ep, id: id, groups: dialGroupsOf(ep.Addr()), at: now}
	if scope.isFile {
		a.files = []filehash.Digest{scope.file}
	}
	b.attempts = append(b.attempts, a)
}

// done ends one caller's hold. completed: the handshake completed with the
// expected node ID (and, for a relay, the Punch was not refused); the
// attempt then no longer counts, for anyone. Otherwise, including an
// attempt given up, it counts as failed once its last holder is done.
func (c *dialCharge) done(completed bool) {
	if c == nil {
		return
	}
	c.once.Do(func() {
		b := c.b
		b.mu.Lock()
		defer b.mu.Unlock()
		a := c.a
		if completed {
			a.pending = false
			a.holders = 0
			b.attempts = slices.DeleteFunc(b.attempts, func(x *dialAttempt) bool { return x == a })
			return
		}
		if a.holders--; a.holders <= 0 && a.pending {
			a.pending = false
		}
	})
}

// cancel ends a hold on an attempt that was never dialled: it does not
// count, unless another caller holds it.
func (c *dialCharge) cancel() {
	if c == nil {
		return
	}
	c.once.Do(func() {
		b := c.b
		b.mu.Lock()
		defer b.mu.Unlock()
		if c.a.holders--; c.a.holders <= 0 && c.a.pending {
			b.attempts = slices.DeleteFunc(b.attempts, func(x *dialAttempt) bool { return x == c.a })
		}
	})
}

// relayConnectError marks a Punch that failed because the relay could not
// be reached: a failed dial at the relay's address.
type relayConnectError struct{ err error }

func (e *relayConnectError) Error() string { return e.err.Error() }
func (e *relayConnectError) Unwrap() error { return e.err }

// punchRefused reports a Punch answer that counts as a failed dial at the
// relay's address: Error{DENIED}, Error{NOT_FOUND} or Error{UNSUPPORTED}
// (ip-diversity.md §2.5, Protocol.md §10.3). BUSY and every other answer
// do not count.
func punchRefused(err error) bool {
	var remote *protocol.RemoteError
	if !errors.As(err, &remote) {
		return false
	}
	switch remote.Code {
	case wire.Error_DENIED, wire.Error_NOT_FOUND, wire.Error_UNSUPPORTED:
		return true
	}
	return false
}
