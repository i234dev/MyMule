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
	nodeRate  = 10
	hostRate  = 30
	hostOpen  = 64
	siteOpen  = 256
	banPeriod = 24 * time.Hour
	settle    = 5 * time.Second
)

var (
	// ErrPeerConnected indicates that this transport already holds or
	// is opening a connection to this peer in the destination family.
	ErrPeerConnected = errors.New("ed3k: peer already connected in this address family")
	// ErrConnectionDraining indicates that an overlapping connection won.
	ErrConnectionDraining = errors.New("ed3k: connection is draining")
)

type peerFamily struct {
	id   [identity.NodeIDSize]byte
	ipv4 bool
}

type connectionLink struct {
	conn     *quic.Conn
	peer     peerFamily
	incoming bool
	open     context.Context
	stopOpen context.CancelCauseFunc
}

type connectionBudget struct {
	mu         sync.Mutex
	local      [identity.NodeIDSize]byte
	named      bool
	now        func() time.Time
	wait       time.Duration
	nextPrune  time.Time
	nodes      map[[identity.NodeIDSize]byte][]time.Time
	hosts      map[netip.Prefix][]time.Time
	bans       map[[identity.NodeIDSize]byte]time.Time
	live       map[*quic.Conn]*connectionLink
	primary    map[peerFamily]*connectionLink
	dials      map[peerFamily]bool
	restarting map[peerFamily]bool
}

func newConnectionBudget(local [identity.NodeIDSize]byte, named bool) *connectionBudget {
	return &connectionBudget{
		local: local, named: named, now: time.Now, wait: settle,
		nodes:   make(map[[identity.NodeIDSize]byte][]time.Time),
		hosts:   make(map[netip.Prefix][]time.Time),
		bans:    make(map[[identity.NodeIDSize]byte]time.Time),
		live:    make(map[*quic.Conn]*connectionLink),
		primary: make(map[peerFamily]*connectionLink),
		dials:   make(map[peerFamily]bool), restarting: make(map[peerFamily]bool),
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
		return nil, &quic.ApplicationError{ErrorCode: CodeDenied}
	}
	if b.dials[peer] {
		return nil, ErrPeerConnected
	}
	for conn, link := range b.live {
		if link.peer == peer && conn.Context().Err() == nil {
			return nil, ErrPeerConnected
		}
	}
	b.dials[peer] = true
	return func() {
		b.mu.Lock()
		delete(b.dials, peer)
		b.mu.Unlock()
	}, nil
}

// record retains at most limit recent handshakes. Refused handshakes still
// count, so a busy address must wait for its own sliding window to clear.
func record[K comparable](history map[K][]time.Time, key K, now time.Time, limit int) bool {
	recent := history[key]
	first := 0
	for first < len(recent) && !now.Before(recent[first].Add(time.Minute)) {
		first++
	}
	n := copy(recent, recent[first:])
	recent = recent[:n]
	over := len(recent) >= limit
	if over {
		copy(recent, recent[1:])
		recent = recent[:limit-1]
	}
	history[key] = append(recent, now)
	return over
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
	busy := !exempt && record(b.hosts, host, now, hostRate)
	if now.Before(b.bans[id]) {
		return CodeDenied, false
	}
	if record(b.nodes, id, now, nodeRate) {
		delete(b.nodes, id)
		b.bans[id] = now.Add(banPeriod)
		return CodeDenied, true
	}
	if busy {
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

func (b *connectionBudget) connect(qc *quic.Conn, id [identity.NodeIDSize]byte, incoming bool) (*connectionLink, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	addr := portIP(qc.RemoteAddr())
	if !addr.IsValid() {
		return nil, &quic.ApplicationError{ErrorCode: CodeDenied}
	}
	peer := peerFamily{id, addr.Is4()}
	if incoming {
		code, banned := b.charge(id, addr, b.now())
		if banned {
			for conn, link := range b.live {
				if link.peer.id == id {
					link.stopOpen(ErrConnectionDraining)
					go conn.CloseWithError(CodeDenied, "")
				}
			}
		}
		if code != CodeClosed {
			return nil, &quic.ApplicationError{ErrorCode: code}
		}
	} else if b.now().Before(b.bans[id]) {
		return nil, &quic.ApplicationError{ErrorCode: CodeDenied}
	}
	old := b.primary[peer]
	if old != nil && old.conn.Context().Err() != nil {
		old = nil
	}
	if b.restarting[peer] || (old != nil && !incoming && !old.incoming) {
		return nil, &quic.ApplicationError{ErrorCode: CodeClosed}
	}

	open, stop := context.WithCancelCause(qc.Context())
	link := &connectionLink{conn: qc, peer: peer, incoming: incoming, open: open, stopOpen: stop}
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
	if old.incoming == incoming {
		b.restarting[peer] = true
		go b.probeRestart(old, link)
		return link, nil
	}

	// Both nodes keep the connection opened by the lower node ID.
	keepIncoming := bytes.Compare(id[:], b.local[:]) < 0
	loser := old
	if keepIncoming != incoming {
		b.primary[peer] = old
		loser = link
	}
	loser.stopOpen(ErrConnectionDraining)
	go b.drain(loser)
	return link, nil
}

func (b *connectionBudget) lookup(qc *quic.Conn) *connectionLink {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.live[qc]
}

func (b *connectionBudget) drain(link *connectionLink) {
	timer := time.NewTimer(b.wait)
	defer timer.Stop()
	select {
	case <-link.conn.Context().Done():
		return
	case <-timer.C:
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for link.conn.HasOpenBidiStreams() {
		select {
		case <-link.conn.Context().Done():
			return
		case <-ticker.C:
		}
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
		loser.stopOpen(ErrConnectionDraining)
		loser.conn.CloseWithError(CodeClosed, "")
	}
}
