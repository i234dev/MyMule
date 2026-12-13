package transport

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"mymule/ed3k/identity"
	quic "mymule/ed3k/third_party/gen/quic"
)

const (
	nodeRate   = 10
	hostRate   = 30
	hostOpen   = 64
	siteOpen   = 256
	banPeriod  = 24 * time.Hour
	settle     = 5 * time.Second
	drainLimit = 30 * time.Second
	maxBans    = 65536
)

var (
	// ErrPeerConnected indicates that this transport already holds or
	// is opening a connection to this peer in the destination family.
	ErrPeerConnected = errors.New("ed3k: peer already connected in this address family")
	// ErrPeerDenied indicates that local policy denied this dial.
	ErrPeerDenied = errors.New("ed3k: dial denied by local policy")
	// ErrConnectionDraining indicates that an overlapping connection won.
	ErrConnectionDraining = errors.New("ed3k: connection is draining")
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
	conn     *quic.Conn
	peer     peerFamily
	incoming bool
	opened   time.Time
	open     streamGate
	accept   streamGate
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
}

func newConnectionBudget(local [identity.NodeIDSize]byte, named bool) *connectionBudget {
	return &connectionBudget{
		blocked: make(map[netip.Prefix]time.Time), local: local, named: named, now: time.Now, wait: settle, drainFor: drainLimit,
		nodes:   make(map[[identity.NodeIDSize]byte][]time.Time),
		hosts:   make(map[netip.Prefix][]time.Time),
		bans:    make(map[[identity.NodeIDSize]byte]time.Time),
		live:    make(map[*quic.Conn]*connectionLink),
		primary: make(map[peerFamily]*connectionLink),
		dials:   make(map[dialAddress]bool), restarting: make(map[peerFamily]bool),
		draining: make(map[peerFamily]*connectionLink),
	}
}

func portIP(addr net.Addr) netip.Addr {
	if udp, ok := addr.(*net.UDPAddr); ok && udp != nil {
		return udp.AddrPort().Addr().Unmap().WithZone("")
	}
	return netip.Addr{}
}

func (b *connectionBudget) beginDial(id [identity.NodeIDSize]byte, addr *net.UDPAddr) (func(), error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	peer := peerFamily{id, portIP(addr).Is4()}
	if b.now().Before(b.bans[id]) {
		return nil, ErrPeerDenied
	}
	endpoint := addr.AddrPort()
	dial := dialAddress{peer, netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port())}
	if b.dials[dial] {
		return nil, ErrPeerConnected
	}
	for conn, link := range b.live {
		if link.peer == peer && conn.Context().Err() == nil {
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

// record retains at most limit recent handshakes. A full window stays
// unchanged so an attempt that did not reserve a place cannot extend it.
func record[K comparable](history map[K][]time.Time, key K, now time.Time, limit int) bool {
	recent := recentHandshakes(history[key], now)
	if len(recent) >= limit {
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

func (b *connectionBudget) exempt(addr netip.Addr) bool {
	return b.named && (addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast())
}

// charge is called with the budget mutex held, only after TLS Finished.
func (b *connectionBudget) charge(id [identity.NodeIDSize]byte, addr netip.Addr, now time.Time) (CloseCode, bool) {
	b.prune(now)
	host, site := addressGroups(addr)
	exempt := b.exempt(addr)
	if now.Before(b.bans[id]) {
		return CodeDenied, false
	}
	if !exempt && now.Before(b.blocked[host]) {
		return CodeDenied, false
	}
	if !exempt && len(recentHandshakes(b.hosts[host], now)) >= hostRate {
		return CodeBusy, false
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

func (b *connectionBudget) recordAdmission(addr netip.Addr, now time.Time) {
	if !b.exempt(addr) {
		host, _ := addressGroups(addr)
		record(b.hosts, host, now, hostRate)
	}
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
	old := b.primary[peer]
	if old != nil && old.conn.Context().Err() != nil {
		old = nil
	}
	if b.restarting[peer] || b.draining[peer] != nil || (old != nil && !incoming && !old.incoming) {
		if incoming {
			return nil, &quic.ApplicationError{ErrorCode: CodeClosed}
		}
		return nil, ErrPeerConnected
	}

	if incoming {
		b.recordAdmission(addr, now)
	}
	link := &connectionLink{conn: qc, peer: peer, incoming: incoming, opened: now}
	link.open.start(qc.Context())
	link.accept.start(qc.Context())
	b.live[qc] = link
	b.primary[peer] = link
	context.AfterFunc(qc.Context(), func() {
		b.mu.Lock()
		delete(b.live, qc)
		if b.primary[peer] == link {
			delete(b.primary, peer)
		}
		b.mu.Unlock()
	})
	if old == nil {
		return link, nil
	}
	keepIncoming := bytes.Compare(id[:], b.local[:]) < 0
	if old.incoming == incoming || (incoming && !keepIncoming && !now.Before(old.opened.Add(b.wait))) {
		b.restarting[peer] = true
		go b.probeRestart(old, link)
		return link, nil
	}

	// Both nodes keep the connection opened by the lower node ID.
	loser := old
	if keepIncoming != incoming {
		b.primary[peer] = old
		loser = link
	}
	loser.open.stop()
	b.draining[peer] = loser
	go b.drain(loser, b.primary[peer])
	return link, nil
}

func (b *connectionBudget) lookup(qc *quic.Conn) *connectionLink {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.live[qc]
}

func (b *connectionBudget) drain(link, winner *connectionLink) {
	defer func() {
		b.mu.Lock()
		delete(b.draining, link.peer)
		b.mu.Unlock()
	}()
	restore := func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		current := b.primary[link.peer]
		if link.conn.Context().Err() == nil && (current == winner || current == nil) &&
			!b.now().Before(b.bans[link.peer.id]) {
			b.primary[link.peer] = link
			link.open.start(link.conn.Context())
			link.accept.start(link.conn.Context())
		}
	}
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

	deadline := time.NewTimer(b.drainFor)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for link.conn.HasOpenBidiStreams() {
		select {
		case <-link.conn.Context().Done():
			return
		case <-winner.conn.Context().Done():
			restore()
			return
		case <-deadline.C:
			link.conn.CloseWithError(CodeClosed, "")
			return
		case <-ticker.C:
		}
	}
	if winner.conn.Context().Err() != nil {
		restore()
		return
	}
	link.conn.CloseWithError(CodeClosed, "")
}

func (b *connectionBudget) probeRestart(old, current *connectionLink) {
	baseline := old.conn.Ping()
	timer := time.NewTimer(b.wait)
	defer timer.Stop()
	select {
	case <-old.conn.Context().Done():
	case <-current.conn.Context().Done():
	case <-timer.C:
	}
	b.mu.Lock()
	delete(b.restarting, current.peer)
	oldAlive := old.conn.Context().Err() == nil
	newAlive := current.conn.Context().Err() == nil
	active := b.primary[current.peer]
	var loser *connectionLink
	if oldAlive && (active == current || active == nil) {
		if !newAlive || old.conn.ReceivedApplicationPackets() != baseline {
			b.primary[current.peer] = old
			loser = current
		} else {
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

// Deny applies a local transfer decision to live sessions and future admissions.
// Other identities already connected from the same host are left alone.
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
	if host.IsValid() && hostUntil.After(b.now()) && hostUntil.After(b.blocked[host]) {
		b.blocked[host] = hostUntil
	}
}
