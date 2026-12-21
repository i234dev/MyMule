package transport

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"mymule/ed3k/identity"
	quic "mymule/ed3k/third_party/gen/quic"
)

const (
	nodeRate  = 10
	hostRate  = 30
	hostOpen  = 64
	siteOpen  = 256
	banPeriod = 24 * time.Hour
	settle    = 5 * time.Second
	// lostLimit is how long a losing duplicate may stay open after it lost,
	// for exchanges that cannot move (§4.6).
	lostLimit = 60 * time.Second
	maxBans   = 65536
	// Wait after BUSY (§4.6): first wait, longest wait, and how long a
	// connection must have been open to reset it.
	busyWait  = 30 * time.Second
	busyMax   = 10 * time.Minute
	busyReset = 60 * time.Second
)

var (
	// ErrPeerConnected indicates that this transport already holds or
	// is opening a connection to this peer in the destination family.
	ErrPeerConnected = errors.New("ed3k: peer already connected in this address family")
	// ErrPeerDenied indicates that local policy denied this dial.
	ErrPeerDenied = errors.New("ed3k: dial denied by local policy")
	// ErrConnectionDraining indicates that an overlapping connection won.
	ErrConnectionDraining = errors.New("ed3k: connection is draining")
	// ErrPeerBusy indicates that the peer closed a connection with BUSY
	// and the wait of §4.6 before dialling it again has not passed.
	ErrPeerBusy = errors.New("ed3k: peer answered BUSY; waiting before dialling it again")
)

type peerFamily struct {
	id   [identity.NodeIDSize]byte
	ipv4 bool
}

type dialAddress struct {
	peer peerFamily
	addr netip.AddrPort
}

// streamGate cancels blocked stream operations when a connection loses a
// tie. An operation keeps its original context if the connection recovers.
type streamGate struct {
	mu     sync.Mutex
	ctx    context.Context
	cancel context.CancelCauseFunc
}

func (g *streamGate) start(parent context.Context) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctx == nil || g.ctx.Err() != nil {
		g.ctx, g.cancel = context.WithCancelCause(parent)
	}
}

func (g *streamGate) stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cancel(ErrConnectionDraining)
}

func (g *streamGate) context() context.Context {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ctx
}

type connectionLink struct {
	budget   *connectionBudget
	conn     *quic.Conn
	handle   atomic.Pointer[Conn] // set once Dial or Accept hands it out
	peer     peerFamily
	incoming bool
	opened   time.Time
	open     streamGate
	accept   streamGate
	lost     chan struct{} // closed once it loses a duplicate resolution
	lostOnce sync.Once
}

// retired reports a connection the budget is closing: neither side may
// start an exchange on it any more.
func (l *connectionLink) retired() bool {
	return l.conn.Context().Err() != nil || l.open.context().Err() != nil && l.accept.context().Err() != nil
}

func (l *connectionLink) markLost() { l.lostOnce.Do(func() { close(l.lost) }) }

// busyBackoff is the wait after BUSY of one peer.
type busyBackoff struct {
	wait  time.Duration
	until time.Time
}

type connectionBudget struct {
	blocked    map[netip.Prefix]time.Time
	mu         sync.Mutex
	local      [identity.NodeIDSize]byte
	named      bool
	now        func() time.Time
	wait       time.Duration
	drainFor   time.Duration
	nextPrune  time.Time
	nodes      map[[identity.NodeIDSize]byte][]time.Time
	hosts      map[netip.Prefix][]time.Time
	bans       map[[identity.NodeIDSize]byte]time.Time
	live       map[*quic.Conn]*connectionLink
	primary    map[peerFamily]*connectionLink
	dials      map[dialAddress]bool
	draining   map[peerFamily]*connectionLink
	restarting map[peerFamily]bool
	busy       map[[identity.NodeIDSize]byte]*busyBackoff
}

func newConnectionBudget(local [identity.NodeIDSize]byte, named bool) *connectionBudget {
	return &connectionBudget{
		blocked: make(map[netip.Prefix]time.Time), local: local, named: named, now: time.Now, wait: settle, drainFor: lostLimit,
		nodes:   make(map[[identity.NodeIDSize]byte][]time.Time),
		hosts:   make(map[netip.Prefix][]time.Time),
		bans:    make(map[[identity.NodeIDSize]byte]time.Time),
		live:    make(map[*quic.Conn]*connectionLink),
		primary: make(map[peerFamily]*connectionLink),
		dials:   make(map[dialAddress]bool), restarting: make(map[peerFamily]bool),
		draining: make(map[peerFamily]*connectionLink),
		busy:     make(map[[identity.NodeIDSize]byte]*busyBackoff),
	}
}

func portIP(addr net.Addr) netip.Addr {
	if udp, ok := addr.(*net.UDPAddr); ok && udp != nil {
		return udp.AddrPort().Addr().Unmap().WithZone("")
	}
	return netip.Addr{}
}

func (b *connectionBudget) beginDial(id [identity.NodeIDSize]byte, addr *net.UDPAddr) (func(), error) {
	return b.beginDialMode(id, addr, false)
}

// beginDialMode with check set lets a check dial (WithCheckDial) go out
// while the peer's own inbound connection lives in that family.
func (b *connectionBudget) beginDialMode(id [identity.NodeIDSize]byte, addr *net.UDPAddr, check bool) (func(), error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	peer := peerFamily{id, portIP(addr).Is4()}
	now := b.now()
	if now.Before(b.bans[id]) {
		return nil, ErrPeerDenied
	}
	if wait := b.busy[id]; wait != nil {
		for conn, link := range b.live {
			if link.peer.id == id && conn.Context().Err() == nil && !now.Before(link.opened.Add(busyReset)) {
				delete(b.busy, id) // a connection open 60 s resets the wait
			}
		}
		if b.busy[id] != nil && now.Before(wait.until) {
			return nil, ErrPeerBusy
		}
	}
	endpoint := addr.AddrPort()
	dial := dialAddress{peer, netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port())}
	if b.dials[dial] {
		return nil, ErrPeerConnected
	}
	for conn, link := range b.live {
		if link.peer == peer && conn.Context().Err() == nil && !(check && link.incoming) {
			return nil, ErrPeerConnected
		}
	}
	b.dials[dial] = true
	return func() {
		b.mu.Lock()
		delete(b.dials, dial)
		b.mu.Unlock()
	}, nil
}

func recentHandshakes(history []time.Time, now time.Time) []time.Time {
	for len(history) > 0 && !now.Before(history[0].Add(time.Minute)) {
		history = history[1:]
	}
	return history
}

// record counts one completed handshake and reports whether the row was
// already at limit. Every completed handshake counts, also one then refused
// (§4.6, review T14): a full row drops its oldest time and keeps the newest
// limit, so it holds no more memory and a peer retrying against it stays
// refused until a minute passes without limit handshakes.
func record[K comparable](history map[K][]time.Time, key K, now time.Time, limit int) bool {
	recent := recentHandshakes(history[key], now)
	if len(recent) >= limit {
		copy(recent, recent[len(recent)-limit+1:])
		recent = recent[:limit]
		recent[limit-1] = now
		history[key] = recent
		return true
	}
	history[key] = append(recent, now)
	return false
}

func pruneHistory[K comparable](history map[K][]time.Time, now time.Time) {
	for key, recent := range history {
		if !now.Before(recent[len(recent)-1].Add(time.Minute)) {
			delete(history, key)
		}
	}
}

func (b *connectionBudget) prune(now time.Time) {
	if now.Before(b.nextPrune) {
		return
	}
	b.nextPrune = now.Add(time.Minute)
	pruneHistory(b.nodes, now)
	pruneHistory(b.hosts, now)
	for id, wait := range b.busy {
		if !now.Before(wait.until.Add(busyMax)) {
			delete(b.busy, id)
		}
	}
	for host, until := range b.blocked {
		if !now.Before(until) {
			delete(b.blocked, host)
		}
	}
	for id, until := range b.bans {
		if !now.Before(until) {
			delete(b.bans, id)
		}
	}
}

func addressGroups(addr netip.Addr) (host, site netip.Prefix) {
	hostBits, siteBits := 64, 48
	if addr.Is4() {
		hostBits, siteBits = 32, 24
	}
	return netip.PrefixFrom(addr, hostBits).Masked(), netip.PrefixFrom(addr, siteBits).Masked()
}

// hostGroup returns the host group (IPv4 /32, IPv6 /64) a prefix lies in,
// or the zero prefix when it is wider than one.
func hostGroup(p netip.Prefix) netip.Prefix {
	if !p.IsValid() {
		return netip.Prefix{}
	}
	addr, bits := p.Addr(), p.Bits()
	if addr.Is4In6() {
		addr, bits = addr.Unmap(), bits-96
	}
	host, _ := addressGroups(addr.WithZone(""))
	if bits < host.Bits() {
		return netip.Prefix{}
	}
	return host
}

func (b *connectionBudget) exempt(addr netip.Addr) bool {
	return b.named && (addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast())
}

// refusesNewFlow reports an address ban (§4.6, §12.3) for a datagram that
// would start a new flow; the UDP binding then drops it silently. Private
// addresses are exempt where acceptable.
func (b *connectionBudget) refusesNewFlow(source netip.AddrPort) bool {
	addr := source.Addr().Unmap().WithZone("")
	if b.exempt(addr) {
		return false
	}
	host, _ := addressGroups(addr)
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.now().Before(b.blocked[host])
}

// noteBusy starts or doubles the wait after a BUSY close (§4.6).
func (b *connectionBudget) noteBusy(id [identity.NodeIDSize]byte, now time.Time) {
	wait := b.busy[id]
	if wait == nil {
		wait = &busyBackoff{}
		b.busy[id] = wait
	}
	wait.wait = min(max(2*wait.wait, busyWait), busyMax)
	wait.until = now.Add(wait.wait)
}

// noteClosed is called with the mutex held when a connection closes.
func (b *connectionBudget) noteClosed(link *connectionLink, cause error, now time.Time) {
	var ae *quic.ApplicationError
	if errors.As(cause, &ae) && ae.Remote && ae.ErrorCode == CodeBusy {
		b.noteBusy(link.peer.id, now)
	} else if !now.Before(link.opened.Add(busyReset)) {
		delete(b.busy, link.peer.id)
	}
}

// charge is called with the budget mutex held, only after TLS Finished.
// Every completed handshake counts in both rows, also one this section then
// closes (spec 4e1f73e §4.6): a peer retrying against a full host budget or
// open-connection limit uses up its node-ID budget too, and a refused one
// counts in the host row as well (review T14): the address is admitted again
// once its last 30 handshakes lie a minute back.
func (b *connectionBudget) charge(id [identity.NodeIDSize]byte, addr netip.Addr, now time.Time) (CloseCode, bool) {
	b.prune(now)
	host, site := addressGroups(addr)
	exempt := b.exempt(addr)
	hostFull := !exempt && record(b.hosts, host, now, hostRate)
	if now.Before(b.bans[id]) {
		return CodeDenied, false
	}
	if !exempt && now.Before(b.blocked[host]) {
		return CodeDenied, false
	}
	if record(b.nodes, id, now, nodeRate) {
		if len(b.bans) >= maxBans {
			// Refuse this node on its existing window without displacing an active ban.
			return CodeDenied, false
		}
		delete(b.nodes, id)
		b.bans[id] = now.Add(banPeriod)
		return CodeDenied, true
	}
	if hostFull {
		return CodeBusy, false
	}
	if exempt {
		return CodeClosed, false
	}
	var sameHost, sameSite int
	for qc := range b.live {
		if qc.Context().Err() != nil {
			continue
		}
		current := portIP(qc.RemoteAddr())
		if host.Contains(current) {
			sameHost++
		}
		if site.Contains(current) {
			sameSite++
		}
	}
	if sameHost >= hostOpen || sameSite >= siteOpen {
		return CodeBusy, false
	}
	return CodeClosed, false
}

func alive(link *connectionLink) *connectionLink {
	if link != nil && link.conn.Context().Err() != nil {
		return nil
	}
	return link
}

func (b *connectionBudget) connect(qc *quic.Conn, id [identity.NodeIDSize]byte, incoming bool) (*connectionLink, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	addr := portIP(qc.RemoteAddr())
	if !addr.IsValid() {
		return nil, &quic.ApplicationError{ErrorCode: CodeDenied}
	}
	peer := peerFamily{id, addr.Is4()}
	now := b.now()
	if incoming {
		code, banned := b.charge(id, addr, now)
		if banned {
			for conn, link := range b.live {
				if link.peer.id == id {
					link.open.stop()
					link.accept.stop()
					go conn.CloseWithError(CodeDenied, "")
				}
			}
		}
		if code != CodeClosed {
			return nil, &quic.ApplicationError{ErrorCode: code}
		}
	} else if now.Before(b.bans[id]) {
		return nil, ErrPeerDenied
	}
	old := alive(b.primary[peer])
	drain := alive(b.draining[peer])
	if b.restarting[peer] || !incoming && (drain != nil || old != nil && !old.incoming) {
		if incoming {
			return nil, &quic.ApplicationError{ErrorCode: CodeClosed}
		}
		return nil, ErrPeerConnected
	}

	link := &connectionLink{budget: b, conn: qc, peer: peer, incoming: incoming, opened: now, lost: make(chan struct{})}
	link.open.start(qc.Context())
	link.accept.start(qc.Context())
	b.live[qc] = link
	context.AfterFunc(qc.Context(), func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		delete(b.live, qc)
		if b.primary[peer] == link {
			delete(b.primary, peer)
		}
		b.noteClosed(link, context.Cause(qc.Context()), b.now())
	})
	if drain != nil && drain.incoming {
		// Same opener twice, the old one a losing duplicate: a peer that
		// restarted while it drained is served at once (review T6).
		b.restarting[peer] = true
		go b.probeDuplicate(drain, link)
		return link, nil
	}
	b.place(link, old, now)
	return link, nil
}

// place makes a new connection the peer's in its family, or resolves it
// against old (§4.6). Called with the mutex held.
func (b *connectionBudget) place(link, old *connectionLink, now time.Time) {
	peer := link.peer
	b.primary[peer] = link
	if old == nil {
		return
	}
	keepIncoming := bytes.Compare(peer.id[:], b.local[:]) < 0
	if old.incoming == link.incoming || (link.incoming && !keepIncoming && !now.Before(old.opened.Add(b.wait))) {
		// Same opener twice, or peer restarted while our own connection
		// is open: probe the old one, serving the new one meanwhile.
		b.restarting[peer] = true
		go b.probeRestart(old, link)
		return
	}
	// Both nodes keep the connection opened by the lower node ID.
	loser, winner := old, link
	if keepIncoming != link.incoming {
		loser, winner = link, old
	}
	b.lose(loser, winner)
}

// lose retires a duplicate that lost the simultaneous-dial rule. Called with
// the mutex held.
func (b *connectionBudget) lose(loser, winner *connectionLink) {
	b.primary[loser.peer] = winner
	loser.open.stop()
	loser.markLost()
	b.draining[loser.peer] = loser
	go b.drain(loser, winner)
}

// banned reports a node ID under a ban.
func (b *connectionBudget) banned(id [identity.NodeIDSize]byte) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.now().Before(b.bans[id])
}

func (b *connectionBudget) lookup(qc *quic.Conn) *connectionLink {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.live[qc]
}

// current returns the handed-out connection new exchanges with the peer go
// on in its family: the kept one, whichever side opened it.
func (b *connectionBudget) current(peer peerFamily) *Conn {
	b.mu.Lock()
	defer b.mu.Unlock()
	if link := alive(b.primary[peer]); link != nil {
		return link.handle.Load()
	}
	return nil
}

// PeerConn returns the connection this transport keeps with the peer in one
// address family, whichever side opened it (§4.6: it carries the requests of
// both sides), once Dial or Listener.Accept has handed it out, whatever its
// remote address. It is never a losing duplicate, except one serving again
// because the kept connection closed within 5 s of the tie (see drain). Nil
// when there is none, when it is still in the accept queue, or without a
// connection budget (plain interop transports): PeerConnecting tells the
// accept-queue case apart.
func (t *Transport) PeerConn(id [identity.NodeIDSize]byte, ipv4 bool) *Conn {
	if t.budget == nil {
		return nil
	}
	return t.budget.current(peerFamily{id, ipv4})
}

// PeerConnecting reports a live connection kept with the peer in one family
// that Dial or Listener.Accept has not handed out yet (PeerConn is nil for
// it): its Hello comes shortly, or it closes.
func (t *Transport) PeerConnecting(id [identity.NodeIDSize]byte, ipv4 bool) bool {
	if t.budget == nil {
		return false
	}
	b := t.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	link := alive(b.primary[peerFamily{id, ipv4}])
	return link != nil && link.handle.Load() == nil && !link.retired()
}

// drain closes a losing duplicate with CLOSED once no exchange is open on
// it and ≥ 5 s passed since it lost, or 60 s after it lost whatever is open
// (spec 4e1f73e §4.6; review T2): the openers of long exchanges move them
// to the kept connection meanwhile (Conn.Superseded).
//
// If the kept connection closes during the first 5 s, while the loser still
// accepts the peer's exchanges, the loser serves again as the peer's
// connection. Once its accept side stopped, a session serving it has
// returned for good (review W2), so it is closed instead of restored: a
// connection nobody accepts on must not become the one new exchanges use.
func (b *connectionBudget) drain(link, winner *connectionLink) {
	defer func() {
		b.mu.Lock()
		if b.draining[link.peer] == link {
			delete(b.draining, link.peer)
		}
		b.mu.Unlock()
	}()
	closeLoser := func() {
		link.open.stop()
		link.accept.stop()
		link.conn.CloseWithError(CodeClosed, "")
	}
	restore := func() {
		b.mu.Lock()
		current := b.primary[link.peer]
		restored := link.conn.Context().Err() == nil && (current == winner || current == nil) &&
			!b.now().Before(b.bans[link.peer.id])
		if restored {
			b.primary[link.peer] = link
			link.open.start(link.conn.Context())
		}
		b.mu.Unlock()
		if !restored {
			closeLoser()
		}
	}
	deadline := time.NewTimer(b.drainFor)
	defer deadline.Stop()
	timer := time.NewTimer(b.wait)
	defer timer.Stop()
	select {
	case <-link.conn.Context().Done():
		return
	case <-winner.conn.Context().Done():
		restore()
		return
	case <-timer.C:
	}
	link.accept.stop()

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for link.conn.HasOpenBidiStreams() {
		select {
		case <-link.conn.Context().Done():
			return
		case <-winner.conn.Context().Done():
			// Exchanges already open finish here only if the peer keeps
			// them; nothing new is accepted, so the connection closes now.
			closeLoser()
			return
		case <-deadline.C:
			closeLoser()
			return
		case <-ticker.C:
		}
	}
	closeLoser()
}

// answered waits up to b.wait for any QUIC packet on old after a PING, and
// returns as soon as one arrives (review T5) or either connection closes.
func (b *connectionBudget) answered(old, current *connectionLink) bool {
	baseline := old.conn.Ping()
	timer := time.NewTimer(b.wait)
	defer timer.Stop()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if old.conn.ReceivedApplicationPackets() != baseline {
			return true
		}
		select {
		case <-old.conn.Context().Done():
			return false
		case <-current.conn.Context().Done():
			return false
		case <-timer.C:
			return old.conn.ReceivedApplicationPackets() != baseline
		case <-ticker.C:
		}
	}
}

func (b *connectionBudget) probeRestart(old, current *connectionLink) {
	answered := b.answered(old, current)
	b.mu.Lock()
	delete(b.restarting, current.peer)
	oldAlive := old.conn.Context().Err() == nil
	newAlive := current.conn.Context().Err() == nil
	active := b.primary[current.peer]
	var loser *connectionLink
	if oldAlive && (active == current || active == nil) {
		switch {
		case newAlive && answered && old.incoming != current.incoming:
			// Our own connection is live: the simultaneous-dial rule
			// keeps it (we are the lower opener), the new one drains.
			b.lose(current, old)
		case !newAlive || answered:
			b.primary[current.peer] = old
			loser = current
		default:
			loser = old
		}
	}
	b.mu.Unlock()
	if loser != nil {
		loser.open.stop()
		loser.accept.stop()
		loser.conn.CloseWithError(CodeClosed, "")
	}
}

// probeDuplicate resolves a new connection by the opener of a duplicate
// still draining: a live duplicate keeps the new one out (same opener
// twice); a silent one is closed and the new one placed as usual.
func (b *connectionBudget) probeDuplicate(drain, current *connectionLink) {
	answered := b.answered(drain, current)
	b.mu.Lock()
	delete(b.restarting, current.peer)
	if current.conn.Context().Err() != nil {
		b.mu.Unlock()
		return
	}
	if answered && drain.conn.Context().Err() == nil {
		b.mu.Unlock()
		current.open.stop()
		current.accept.stop()
		current.conn.CloseWithError(CodeClosed, "")
		return
	}
	if b.draining[drain.peer] == drain {
		delete(b.draining, drain.peer)
	}
	b.place(current, alive(b.primary[current.peer]), b.now())
	b.mu.Unlock()
	drain.open.stop()
	drain.accept.stop()
	drain.conn.CloseWithError(CodeClosed, "")
}

// Deny applies a local transfer decision to live sessions and future admissions.
// Other identities already connected from the same host are left alone.
// host names the banned host address (§12.3): a prefix within one host
// group (IPv4 /32, IPv6 /64), an IPv4-mapped or unmasked one included, is
// read as that group, the key the admission checks look up (review W6). A
// wider prefix names no single host and is ignored.
func (t *Transport) Deny(id [identity.NodeIDSize]byte, until time.Time, host netip.Prefix, hostUntil time.Time) {
	b := t.budget
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if until.After(b.now()) && until.After(b.bans[id]) {
		b.bans[id] = until
		for c, link := range b.live {
			if link.peer.id == id {
				link.open.stop()
				link.accept.stop()
				go c.CloseWithError(CodeDenied, "")
			}
		}
	}
	host = hostGroup(host)
	if host.IsValid() && hostUntil.After(b.now()) && hostUntil.After(b.blocked[host]) {
		b.blocked[host] = hostUntil
	}
}
