package obfs

import (
	"container/list"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	mathrand "math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"mymule/ed3k/identity"
)

const (
	maxCreditAddresses = 65536
	creditLifetime     = 30 * time.Second
	maxCredit          = 64 << 10 // Bound unused credit on established paths.
	maxFragmentIDs     = 65536
)

// Socket adapts a UDP PacketConn to the QUIC stack. Its underlying socket
// must have one reader. Connection writes use Writer; WriteTo handles
// acceptor traffic sent before a connection exists.
type Socket struct {
	// Legacy receives non-ed3k datagrams synchronously. Set before starting
	// the reader. The callback must not block or retain the borrowed slice.
	Legacy func(netip.AddrPort, []byte)
	net.PacketConn
	codec codec
	local [identity.ObfIDSize]byte

	// Read a whole UDP payload before enforcing the format limit. This also
	// avoids short-buffer errors on platforms that report UDP truncation.
	readBuffer    [1 << 16]byte
	lastDirection byte
	lastWireSize  int
	incoming      assembly
	mu            sync.Mutex
	outbound      map[netip.AddrPort]map[[identity.ObfIDSize]byte]int
	credit        map[netip.AddrPort]*list.Element
	credits       list.List
	activeCredit  list.List
	ids           map[datagramID]*list.Element
	idExpiry      list.List
	probes        chan Probe
}

// Probe is a decoded reachability datagram, not an authenticated peer.
type Probe struct {
	Source netip.AddrPort
	Nonce  uint64
}

type addressCredit struct {
	addr    netip.AddrPort
	bytes   int
	expires time.Time
	active  bool
}

type datagramID struct {
	addr netip.AddrPort
	id   byte
}

type idLease struct {
	key     datagramID
	expires time.Time
}

// Wrap uses the public network when name is empty.
func Wrap(pc net.PacketConn, node [identity.NodeIDSize]byte, name string) (*Socket, error) {
	c, err := newCodec(name)
	if err != nil {
		return nil, err
	}
	return &Socket{
		PacketConn: pc, codec: c, local: identity.ObfID(node),
		outbound: make(map[netip.AddrPort]map[[identity.ObfIDSize]byte]int),
		credit:   make(map[netip.AddrPort]*list.Element),
		ids:      make(map[datagramID]*list.Element),
		probes:   make(chan Probe, 32),
	}, nil
}

func udpAddr(addr net.Addr) (netip.AddrPort, bool) {
	udp, ok := addr.(*net.UDPAddr)
	if !ok || udp == nil {
		return netip.AddrPort{}, false
	}
	ap := udp.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), ap.IsValid() && ap.Port() != 0
}

// Register enables return traffic for a dial and its connection. The
// caller releases the registration after a failed dial or a closed connection.
func (s *Socket) Register(addr *net.UDPAddr, peer [identity.NodeIDSize]byte) func() {
	key, _ := udpAddr(addr)
	id := identity.ObfID(peer)
	s.mu.Lock()
	if s.outbound[key] == nil {
		s.outbound[key] = make(map[[identity.ObfIDSize]byte]int)
	}
	s.outbound[key][id]++
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		ids := s.outbound[key]
		if ids[id] > 1 {
			ids[id]--
			return
		}
		delete(ids, id)
		if len(ids) == 0 {
			delete(s.outbound, key)
		}
	}
}

// ReadFrom drops unrecognized traffic and incomplete handshake fragments.
// PROBE is dispatched separately and does not enter QUIC.
func (s *Socket) ReadFrom(dst []byte) (int, net.Addr, error) {
	for {
		n, addr, err := s.PacketConn.ReadFrom(s.readBuffer[:])
		if err != nil {
			return 0, nil, err
		}
		source, ok := udpAddr(addr)
		if !ok {
			continue
		}
		if s.Legacy != nil && n > 0 && s.isLegacy(source, s.readBuffer[:n]) {
			s.Legacy(source, s.readBuffer[:n])
			continue
		}
		if n < overhead || n > maxWireSize {
			continue
		}
		now := time.Now()
		body, wireBytes, direction := s.receive(source, s.readBuffer[:n], now)
		if len(body) == 0 || len(body) > len(dst) {
			continue
		}
		s.lastDirection, s.lastWireSize = direction, wireBytes
		return copy(dst, body), addr, nil
	}
}

// LastDatagram is read by QUIC on the same goroutine as ReadFrom.
func (s *Socket) LastDatagram() (bool, int) {
	return s.lastDirection == toAcceptor, s.lastWireSize
}

// CreditDatagram is called only when QUIC routes server-side bytes to a
// path that has not been validated.
func (s *Socket) CreditDatagram(addr net.Addr, n int) {
	if key, ok := udpAddr(addr); ok && n > 0 {
		s.addCredit(key, n, time.Now())
	}
}

func (s *Socket) receive(source netip.AddrPort, packet []byte, now time.Time) ([]byte, int, byte) {
	s.incoming.expire(now)
	s.mu.Lock()
	var keys [][identity.ObfIDSize]byte
	for id := range s.outbound[source] {
		keys = append(keys, id)
	}
	s.mu.Unlock()
	for _, id := range keys {
		if k, body, ok := s.codec.open(packet, id, fromAcceptor); ok {
			b, n := s.complete(source, id, fromAcceptor, k, body, len(packet), now)
			return b, n, fromAcceptor
		}
	}
	if k, body, ok := s.codec.open(packet, s.local, toAcceptor); ok {
		b, n := s.complete(source, s.local, toAcceptor, k, body, len(packet), now)
		return b, n, toAcceptor
	}
	return nil, 0, toAcceptor
}

func (s *Socket) complete(source netip.AddrPort, id [identity.ObfIDSize]byte, direction byte, k kind, body []byte, n int, now time.Time) ([]byte, int) {
	// Network activity is not a contact or identity verification.
	if listener, ok := s.PacketConn.(interface {
		Unmasked(netip.AddrPort, time.Time)
	}); ok {
		listener.Unmasked(source, now)
	}
	switch k {
	case fragment:
		return s.incoming.add(fragmentKey{source, id, direction, body[0]}, int(body[1]>>4), int(body[1]&15), body[2:], n, now)
	case probe:
		select {
		case s.probes <- Probe{Source: source, Nonce: binary.BigEndian.Uint64(body)}:
		default:
		}
		return nil, 0
	default:
		return body, n
	}
}

func (s *Socket) Probes() <-chan Probe { return s.probes }

// SendProbe sends one PROBE keyed to its recipient. The caller applies
// reachability and NAT traversal authorization and rate limits.
func (s *Socket) SendProbe(to netip.AddrPort, peer [identity.NodeIDSize]byte, nonce uint64) error {
	if !to.IsValid() || to.Port() == 0 {
		return errors.New("ed3k: invalid PROBE destination")
	}
	var body [8]byte
	binary.BigEndian.PutUint64(body[:], nonce)
	w := sender{socket: s, id: identity.ObfID(peer), direction: toAcceptor}
	packet := w.packet(probe, body[:])
	n, err := s.PacketConn.WriteTo(packet, net.UDPAddrFromAddrPort(to))
	if err == nil && n != len(packet) {
		return io.ErrShortWrite
	}
	return err
}

func (s *Socket) addCredit(addr netip.AddrPort, n int, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.credit[addr]
	if e == nil {
		if len(s.credit) >= maxCreditAddresses && !s.evictCredit(now) {
			return
		}
		e = s.credits.PushBack(&addressCredit{addr: addr})
		s.credit[addr] = e
	}
	c := e.Value.(*addressCredit)
	if !now.Before(c.expires) {
		c.bytes = 0
		if c.active {
			s.activeCredit.Remove(e)
			c.active = false
			e = s.credits.PushBack(c)
			s.credit[addr] = e
		}
	}
	c.bytes = min(maxCredit, c.bytes+3*n)
	c.expires = now.Add(creditLifetime)
	if c.active {
		s.activeCredit.MoveToBack(e)
	} else {
		s.credits.MoveToBack(e)
	}
}

// Prefer expired entries, then speculative entries. New sources never
// displace an unexpired route that has already served a connection.
func (s *Socket) evictCredit(now time.Time) bool {
	queue := &s.credits
	old := queue.Front()
	active := s.activeCredit.Front()
	if active != nil && !now.Before(active.Value.(*addressCredit).expires) {
		queue, old = &s.activeCredit, active
	}
	if old == nil {
		return false
	}
	delete(s.credit, old.Value.(*addressCredit).addr)
	queue.Remove(old)
	return true
}

func (s *Socket) reserve(addr netip.AddrPort, n int, now time.Time, live bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.credit[addr]
	if e == nil {
		return false
	}
	c := e.Value.(*addressCredit)
	if !now.Before(c.expires) || n > c.bytes {
		return false
	}
	c.bytes -= n
	if live && !c.active {
		s.credits.Remove(e)
		c.active = true
		// Insertion must maintain expiration order in the protected queue.
		c.expires = now.Add(creditLifetime)
		s.credit[addr] = s.activeCredit.PushBack(c)
	}
	return true
}

// UnvalidatedQUICSize is the largest unpadded QUIC datagram the recorded
// credit permits for addr. A subsequent write still reserves its wire bytes.
func (s *Socket) UnvalidatedQUICSize(addr net.Addr) int {
	key, ok := udpAddr(addr)
	if !ok {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.credit[key]; e != nil {
		c := e.Value.(*addressCredit)
		if time.Now().Before(c.expires) {
			return max(0, c.bytes-overhead)
		}
	}
	return 0
}

func (s *Socket) SetReadBuffer(size int) error {
	if pc, ok := s.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return pc.SetReadBuffer(size)
	}
	return errors.New("ed3k: UDP socket does not expose a receive buffer")
}

func (s *Socket) SetWriteBuffer(size int) error {
	if pc, ok := s.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return pc.SetWriteBuffer(size)
	}
	return errors.New("ed3k: UDP socket does not expose a send buffer")
}

func (s *Socket) fragmentID(addr netip.AddrPort, now time.Time) *idLease {
	s.mu.Lock()
	defer s.mu.Unlock()
	for first := s.idExpiry.Front(); first != nil; first = s.idExpiry.Front() {
		lease := first.Value.(*idLease)
		if now.Before(lease.expires) {
			break
		}
		delete(s.ids, lease.key)
		s.idExpiry.Remove(first)
	}
	if len(s.ids) >= maxFragmentIDs {
		return nil
	}
	start := byte(mathrand.IntN(256))
	for i := range 256 {
		key := datagramID{addr, start + byte(i)}
		if _, used := s.ids[key]; !used {
			lease := &idLease{key, now.Add(fragmentLifetime)}
			s.ids[key] = s.idExpiry.PushBack(lease)
			return lease
		}
	}
	return nil
}

// Writer is a per-connection sender. Server writes are charged to the
// destination until QUIC validates that path.
func (s *Socket) Writer(isClient bool, peer [identity.NodeIDSize]byte) func([]byte, net.Addr, bool) error {
	w := sender{socket: s, id: s.local, direction: fromAcceptor, live: true}
	if isClient {
		w.id = identity.ObfID(peer)
		w.direction = toAcceptor
	}
	return w.write
}

func (s *Socket) WriteTo(p []byte, addr net.Addr) (int, error) {
	w := sender{socket: s, id: s.local, direction: fromAcceptor, attempts: [4]uint8{2, 2, 2, 2}}
	if err := w.write(p, addr, false); err != nil {
		return 0, err
	}
	return len(p), nil
}

type sender struct {
	socket    *Socket
	id        [identity.ObfIDSize]byte
	direction byte
	live      bool

	mu       sync.Mutex
	attempts [4]uint8
}

func (w *sender) write(p []byte, addr net.Addr, validated bool) error {
	destination, ok := udpAddr(addr)
	if !ok || len(p) == 0 || len(p) > InitialWireLimit-overhead {
		return errors.New("ed3k: invalid QUIC datagram or UDP destination")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	onWire, lease := w.shape(p, destination, now)
	size := 0
	for _, piece := range onWire {
		size += len(piece)
	}
	if w.direction == fromAcceptor && !validated && !w.socket.reserve(destination, size, now, w.live) {
		// An unfragmented, unpadded datagram can still fit the budget.
		// If even it exceeds the budget, QUIC will treat it as lost.
		if lease != nil {
			w.socket.releaseFragmentID(lease)
			lease = nil
		}
		if !w.socket.reserve(destination, len(p)+overhead, now, w.live) {
			return nil
		}
		k := data
		if p[0]&0x80 != 0 {
			k = handshake
		}
		onWire = [][]byte{w.socket.codec.seal(nil, w.id, w.direction, randomSalt(), k, nil, p)}
	}
	for i, piece := range onWire {
		n, err := w.socket.PacketConn.WriteTo(piece, addr)
		if i == 0 && lease != nil {
			if n > 0 {
				w.attempts[(p[0]>>4)&3]++
			} else {
				w.socket.releaseFragmentID(lease)
			}
		}
		if err != nil {
			return err
		}
		if n != len(piece) {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (s *Socket) releaseFragmentID(lease *idLease) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.ids[lease.key]; e != nil && e.Value == lease {
		s.idExpiry.Remove(e)
		delete(s.ids, lease.key)
	}
}

func (w *sender) shape(p []byte, addr netip.AddrPort, now time.Time) ([][]byte, *idLease) {
	if p[0]&0x80 == 0 {
		return [][]byte{w.packet(data, p)}, nil
	}
	packetType := (p[0] >> 4) & 3 // QUIC v1 long header (RFC 9000 §17.2).
	if len(p) >= 4 && len(p) <= InitialWireLimit-overhead-2 && w.attempts[packetType] < 2 {
		lease := w.socket.fragmentID(addr, now)
		if lease != nil {
			total := 2 + mathrand.IntN(min(4, len(p))-1)
			pieces := make([][]byte, 0, total)
			for i := range total {
				size := len(p)
				if left := total - i - 1; left > 0 {
					size = 1 + mathrand.IntN(len(p)-left)
				}
				body := make([]byte, 2+size)
				body[0], body[1] = lease.key.id, byte(i<<4|total)
				copy(body[2:], p[:size])
				pieces = append(pieces, w.packet(fragment, body))
				p = p[size:]
			}
			return pieces, lease
		}
	}
	return [][]byte{w.packet(handshake, p)}, nil
}

func (w *sender) packet(k kind, p []byte) []byte {
	var padding [maxPadding]byte
	limit := min(maxPadding, InitialWireLimit-overhead-len(p))
	n := 0
	if limit > 0 && (k != data || len(p) <= 256) {
		n = mathrand.IntN(limit + 1)
		rand.Read(padding[:n])
	}
	return w.socket.codec.seal(make([]byte, 0, overhead+n+len(p)), w.id, w.direction, randomSalt(), k, padding[:n], p)
}

func (s *Socket) isLegacy(source netip.AddrPort, packet []byte) bool {
	if len(packet) < overhead || excludedSaltPrefix(packet[0]) {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.outbound[source] {
		if s.codec.matchesMagic(packet, id, fromAcceptor) {
			return false
		}
	}
	return !s.codec.matchesMagic(packet, s.local, toAcceptor)
}
