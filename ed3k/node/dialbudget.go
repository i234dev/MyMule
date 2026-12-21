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
	dialWindow     = time.Hour
	dialFileHost   = 2
	dialFileSite   = 4
	dialFileBlock  = 8
	dialGlobalHost = 8
	// dialFileCap bounds the attempts remembered for one file, and for the
	// node dials together: beyond it only that file's (or the node dials')
	// addresses are kept for later, so one file's false answers cannot use
	// up the attempts of other downloads (§2.5, review D1 item 3).
	dialFileCap = 512
	// dialBudgetCap is a memory backstop over all files: once reached, a
	// file already holding its even share is kept for later. Nothing is
	// ever evicted: that would let false answers free a victim's count.
	dialBudgetCap = 16384
	// dialPendingWake: a pending attempt's end is unknown; an address it
	// blocks is looked at again after this long, or when the budget
	// changes.
	dialPendingWake = 1 * time.Minute
)

// dialScope says what an attempt is made for: a file's sources, or a node
// (a slot offer's callback, a Punch asked for one node), which counts in
// the over-all-files row only (ip-diversity.md §2.5).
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
	node    bool // made for a node: in the node dials' share of the memory
	at      time.Time
	holders int
	pending bool
	// failed: a holder failed while others still hold it; it counts as
	// failed once the last holder is done, even if that one cancels.
	failed bool
	gone   bool // forgotten: no longer in the budget's indexes
}

// dialBudget counts the attempts of one node, indexed by host (the
// over-all-files row and shared attempts) and by file.
type dialBudget struct {
	mu    sync.Mutex
	hosts map[netip.Prefix][]*dialAttempt
	files map[filehash.Digest][]*dialAttempt
	node  []*dialAttempt
	total int
	// expiry: the earliest end of a failed attempt's hour; zero: none.
	expiry time.Time
	// changed is closed, and replaced, when an attempt stops counting
	// before its hour ends, so kept addresses are looked at again.
	changed chan struct{}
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

// changes returns a channel closed at the next change that may let a kept
// address be dialled; nil for no budget.
func (b *dialBudget) changes() <-chan struct{} {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.changed == nil {
		b.changed = make(chan struct{})
	}
	return b.changed
}

func (b *dialBudget) notifyLocked() {
	if b.changed != nil {
		close(b.changed)
		b.changed = nil
	}
}

func (b *dialBudget) addLocked(a *dialAttempt) {
	if b.hosts == nil {
		b.hosts = make(map[netip.Prefix][]*dialAttempt)
		b.files = make(map[filehash.Digest][]*dialAttempt)
	}
	b.hosts[a.groups.host] = append(b.hosts[a.groups.host], a)
	for _, f := range a.files {
		b.files[f] = append(b.files[f], a)
	}
	if a.node {
		b.node = append(b.node, a)
	}
	b.total++
	if !a.pending {
		b.failedLocked(a)
	}
}

// failedLocked notes that a counts as failed from now on, for an hour from
// its start.
func (b *dialBudget) failedLocked(a *dialAttempt) {
	a.pending = false
	if end := a.at.Add(dialWindow); b.expiry.IsZero() || end.Before(b.expiry) {
		b.expiry = end
	}
}

func dropAttempt(list []*dialAttempt, a *dialAttempt) []*dialAttempt {
	return slices.DeleteFunc(list, func(x *dialAttempt) bool { return x == a })
}

// removeLocked forgets a: it no longer counts.
func (b *dialBudget) removeLocked(a *dialAttempt) {
	if a.gone {
		return
	}
	a.gone, a.pending = true, false
	if l := dropAttempt(b.hosts[a.groups.host], a); len(l) > 0 {
		b.hosts[a.groups.host] = l
	} else {
		delete(b.hosts, a.groups.host)
	}
	for _, f := range a.files {
		if l := dropAttempt(b.files[f], a); len(l) > 0 {
			b.files[f] = l
		} else {
			delete(b.files, f)
		}
	}
	if a.node {
		b.node = dropAttempt(b.node, a)
	}
	b.total--
	b.notifyLocked()
}

// pruneLocked forgets failed attempts older than the window, once the
// first of them is.
func (b *dialBudget) pruneLocked(now time.Time) {
	if b.expiry.IsZero() || now.Before(b.expiry) {
		return
	}
	b.expiry = time.Time{}
	var old []*dialAttempt
	for _, list := range b.hosts {
		for _, a := range list {
			if a.pending {
				continue
			}
			if end := a.at.Add(dialWindow); !now.Before(end) {
				old = append(old, a)
			} else if b.expiry.IsZero() || end.Before(b.expiry) {
				b.expiry = end
			}
		}
	}
	for _, a := range old {
		b.removeLocked(a)
	}
}

// ends returns when a stops counting: an hour after its start once failed;
// a pending one is looked at again after dialPendingWake.
func (a *dialAttempt) ends(now time.Time) time.Time {
	if a.pending {
		return now.Add(dialPendingWake)
	}
	return a.at.Add(dialWindow)
}

// freedAt returns when the attempts in list matching in leave room for one
// more under limit: when the (n-limit+1)-th of them stops counting. Zero
// when there is room now.
func freedAt(list []*dialAttempt, in func(*dialAttempt) bool, limit int, now time.Time) time.Time {
	var ends []time.Time
	for _, a := range list {
		if in(a) {
			ends = append(ends, a.ends(now))
		}
	}
	if len(ends) < limit {
		return time.Time{}
	}
	slices.SortFunc(ends, time.Time.Compare)
	return ends[len(ends)-limit]
}

// overLocked reports whether one more attempt at g for scope exceeds a
// limit, and from when every exceeded limit has room again (review D1
// item 8). global is false when the attempt joins one already counted over
// all files: only the file's own rows apply then.
func (b *dialBudget) overLocked(g dialGroups, scope dialScope, global bool, now time.Time) (bool, time.Time) {
	var wake time.Time
	later := func(t time.Time) {
		if t.After(wake) {
			wake = t
		}
	}
	all := func(*dialAttempt) bool { return true }
	if global {
		later(freedAt(b.hosts[g.host], all, dialGlobalHost, now))
	}
	var bucket []*dialAttempt
	switch {
	case scope.isFile:
		bucket = b.files[scope.file]
		later(freedAt(bucket, func(a *dialAttempt) bool { return a.groups.host == g.host }, dialFileHost, now))
		later(freedAt(bucket, func(a *dialAttempt) bool { return a.groups.site == g.site }, dialFileSite, now))
		later(freedAt(bucket, func(a *dialAttempt) bool { return a.groups.block == g.block }, dialFileBlock, now))
		later(freedAt(bucket, all, dialFileCap, now))
	case global:
		bucket = b.node
		later(freedAt(bucket, all, dialFileCap, now))
	}
	if global && b.total >= dialBudgetCap {
		// Memory backstop: refuses only files (or node dials) holding
		// their even share already, so the others go on.
		share := max(1, dialBudgetCap/(len(b.files)+1))
		later(freedAt(bucket, all, share, now))
	}
	if wake.IsZero() {
		return false, time.Time{}
	}
	if !wake.After(now) {
		wake = now.Add(dialPendingWake)
	}
	return true, wake
}

// check reports whether one more attempt at ep for scope would exceed a
// limit, without counting one: for a relay this node is connected to
// already, whose refused Punches still count (§2.5, review D1 item 2).
func (b *dialBudget) check(scope dialScope, ep netip.AddrPort) error {
	if b == nil || b.exempt(ep.Addr()) {
		return nil
	}
	now := b.clock()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(now)
	if over, wake := b.overLocked(dialGroupsOf(ep.Addr()), scope, true, now); over {
		return &dialDeferred{wake}
	}
	return nil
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
	for _, a := range b.hosts[g.host] {
		if !a.pending || a.ep != ep || a.id != id {
			continue
		}
		// The same dial for another caller: counted over all files once.
		if scope.isFile && !slices.Contains(a.files, scope.file) {
			if over, wake := b.overLocked(g, scope, false, now); over {
				return nil, &dialDeferred{wake}
			}
			a.files = append(a.files, scope.file)
			b.files[scope.file] = append(b.files[scope.file], a)
		}
		a.holders++
		return &dialCharge{b: b, a: a}, nil
	}
	if over, wake := b.overLocked(g, scope, true, now); over {
		return nil, &dialDeferred{wake}
	}
	a := &dialAttempt{ep: ep, id: id, groups: g, at: now, holders: 1, pending: true, node: !scope.isFile}
	if scope.isFile {
		a.files = []filehash.Digest{scope.file}
	}
	b.addLocked(a)
	return &dialCharge{b: b, a: a}, nil
}

// failed counts an attempt that failed without being dialled under the
// budget: a Punch refused by a relay this node was already connected to
// (§2.5, Protocol.md §10.3). It is counted even beyond a limit, but not
// beyond the memory caps.
func (b *dialBudget) failed(scope dialScope, ep netip.AddrPort, id kad.ID) {
	if b == nil || b.exempt(ep.Addr()) {
		return
	}
	now := b.clock()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(now)
	bucket := b.node
	if scope.isFile {
		bucket = b.files[scope.file]
	}
	if len(bucket) >= dialFileCap || b.total >= dialBudgetCap && len(bucket) >= max(1, dialBudgetCap/(len(b.files)+1)) {
		return
	}
	a := &dialAttempt{ep: ep, id: id, groups: dialGroupsOf(ep.Addr()), at: now, node: !scope.isFile}
	if scope.isFile {
		a.files = []filehash.Digest{scope.file}
	}
	b.addLocked(a)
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
			b.removeLocked(a)
			return
		}
		a.failed = true
		if a.holders--; a.holders <= 0 && a.pending {
			b.failedLocked(a)
		}
	})
}

// cancel ends a hold on an attempt that was never dialled: it does not
// count, unless another caller holds it or a holder failed it already
// (review D1 item 6).
func (c *dialCharge) cancel() {
	if c == nil {
		return
	}
	c.once.Do(func() {
		b := c.b
		b.mu.Lock()
		defer b.mu.Unlock()
		a := c.a
		if a.holders--; a.holders > 0 || !a.pending {
			return
		}
		if a.failed {
			b.failedLocked(a)
		} else {
			b.removeLocked(a)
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
// do not count. The relay returns T's own Error unchanged (§9.5 step 4) and
// nothing on the wire tells the two apart, so these codes count whoever
// sent them: T sends none of them to a Punch its relay forwarded over its
// reservation, so in practice they are the relay's refusals.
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
