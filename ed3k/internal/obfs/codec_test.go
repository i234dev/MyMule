package obfs

import (
	"bytes"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"mymule/ed3k/identity"
)

func decodeHex(t testing.TB, text string) []byte {
	t.Helper()
	data, err := hex.DecodeString(strings.Join(strings.Fields(text), ""))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func vectorID(t testing.TB) [identity.ObfIDSize]byte {
	t.Helper()
	return [identity.ObfIDSize]byte(decodeHex(t, "cf617f4479e97358c9d31741"))
}

func TestWholeDatagramVectors(t *testing.T) {
	doc, err := os.ReadFile("../../testdata/vectors-v1.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(strings.ReplaceAll(string(doc), "\r\n", "\n"), "### Whole datagrams")
	if !ok {
		t.Fatal("whole datagram vectors missing")
	}
	section, _, _ = strings.Cut(section, "## Derived eD2K")
	value := func(block, name string) []byte {
		re := regexp.MustCompile(`(?m)^  ` + name + ` *= ([0-9a-f]+(?:\n {4,}[0-9a-f]+)*)$`)
		match := re.FindStringSubmatch(block)
		if len(match) != 2 {
			t.Fatalf("missing %s in %q", name, block)
		}
		return decodeHex(t, match[1])
	}
	var blocks []string
	for block := range strings.SplitSeq(section, "\n\n") {
		if strings.Contains(block, "  datagram = ") {
			blocks = append(blocks, block)
		}
	}
	vectors := []struct {
		name      string
		kind      kind
		direction byte
	}{
		{"handshake", handshake, toAcceptor},
		{"first piece", fragment, toAcceptor},
		{"last piece", fragment, toAcceptor},
		{"data", data, fromAcceptor},
		{"probe", probe, toAcceptor},
	}
	if len(blocks) != len(vectors) {
		t.Fatalf("read %d official vectors, want %d", len(blocks), len(vectors))
	}
	c, _ := newCodec("")
	source := netip.MustParseAddrPort("192.0.2.1:4662")
	s := &Socket{codec: c, local: vectorID(t)}
	var handshakeBody []byte
	for index, tt := range vectors {
		t.Run(tt.name, func(t *testing.T) {
			wire := value(blocks[index], "datagram")
			plain := value(blocks[index], "plain")
			pad := int(plain[4] & maxPadding)
			body := plain[headerSize+pad:]
			prefix := [saltSize]byte(wire[:saltSize])
			if k := c.key(s.local, tt.direction, prefix); !bytes.Equal(k[:], value(blocks[index], "key")) {
				t.Errorf("key = %x", k)
			}
			got := c.seal(nil, s.local, tt.direction, prefix, tt.kind, plain[headerSize:headerSize+pad], body)
			if !bytes.Equal(got, wire) {
				t.Errorf("wire = %x, want %x", got, wire)
			}
			k, gotBody, ok := c.open(wire, s.local, tt.direction)
			if !ok || k != tt.kind || !bytes.Equal(gotBody, body) {
				t.Fatalf("open = %d, %x, %v", k, gotBody, ok)
			}
			switch index {
			case 0:
				handshakeBody = body
			case 1:
				if got, credit, _, _ := s.receive(source, wire, time.Now()); got != nil || credit != 0 {
					t.Fatal("incomplete fragment was delivered or credited")
				}
			case 2:
				if got, credit, _, _ := s.receive(source, wire, time.Now()); !bytes.Equal(got, handshakeBody) || credit <= len(got) {
					t.Fatal("assembled packet or wire-byte credit is wrong")
				}
			case 4:
				if got, credit, _, _ := s.receive(source, wire, time.Now()); got != nil || credit != 0 {
					t.Fatal("PROBE reached QUIC or was credited")
				}
			}
		})
	}
}

func TestNetworkAndPacketValidation(t *testing.T) {
	network, err := newCodec("ed3k test")
	if err != nil {
		t.Fatal(err)
	}
	if expected := decodeHex(t, "19f07e3be153aed603e15b7c7c50ee13"); !bytes.Equal(network.netID, expected) {
		t.Fatalf("network ID = %x", network.netID)
	}
	id := vectorID(t)
	salt := randomSalt()
	if k := network.key(id, toAcceptor, [8]byte{1, 2, 3, 4, 5, 6, 7, 8}); !bytes.Equal(k[:], decodeHex(t, "cf09d12875ae26aa9753d30b2841f2114549a29eb7e82ea736bc60f223c5009a")) {
		t.Fatalf("network key = %x", k)
	}
	for _, tt := range []struct {
		k    kind
		body []byte
	}{
		{data, nil}, {data, []byte{0xc3}}, {handshake, []byte{0x40}},
		{fragment, []byte{0}}, {fragment, []byte{0, 0x22}}, {fragment, []byte{0, 1}},
		{probe, make([]byte, 7)}, {probe, make([]byte, 9)},
	} {
		wire := network.seal(nil, id, toAcceptor, salt, tt.k, nil, tt.body)
		if _, _, ok := network.open(wire, id, toAcceptor); ok {
			t.Errorf("decoded invalid datagram kind=%d, body=%x", tt.k, tt.body)
		}
	}
	wire := network.seal(nil, id, toAcceptor, salt, data, []byte{1, 2, 3}, []byte{0x40, 1})
	if _, _, ok := network.open(wire[:overhead+2], id, toAcceptor); ok {
		t.Error("decoded a datagram shorter than its padding")
	}
	if _, _, ok := (codec{}).open(wire, id, toAcceptor); ok {
		t.Error("decoded in the public network")
	}
	if _, _, ok := network.open(wire, id, fromAcceptor); ok {
		t.Error("decoded in the opposite direction")
	}
}

func TestReassemblyLimits(t *testing.T) {
	now := time.Now()
	key := fragmentKey{source: netip.MustParseAddrPort("192.0.2.1:4662")}
	var a assembly
	a.add(key, 1, 2, []byte{7}, 20, now)
	a.add(key, 1, 2, []byte{9}, 20, now)
	a.add(key, 0, 3, []byte{0xc3}, 20, now)
	body, n := a.add(key, 0, 2, []byte{0xc3}, 16, now)
	if !bytes.Equal(body, []byte{0xc3, 7}) || n != 36 {
		t.Fatalf("assembly = %x, %d", body, n)
	}
	a.add(key, 0, 2, []byte{0xc3}, 20, now)
	if body, _ := a.add(key, 1, 2, []byte{7}, 20, now.Add(fragmentLifetime)); body != nil {
		t.Fatal("completed an expired message")
	}
	for i := range maxPerSource + 1 {
		key.id = byte(i + 1)
		a.add(key, 0, 2, []byte{0xc3}, 20, now.Add(fragmentLifetime))
	}
	key.id = 1
	if a.byKey[key] != nil || a.order.Len() != maxPerSource {
		t.Fatal("per-source cap did not evict the oldest message")
	}
	key.id = 42
	a.add(key, 0, 2, make([]byte, maxQUICSize), 1600, now.Add(fragmentLifetime))
	if body, _ := a.add(key, 1, 2, []byte{7}, 20, now.Add(fragmentLifetime)); body != nil || a.byKey[key] != nil {
		t.Fatal("retained an oversized message")
	}
}

type recordedSocket struct {
	net.PacketConn
	out [][]byte
}

func (s *recordedSocket) WriteTo(p []byte, _ net.Addr) (int, error) {
	s.out = append(s.out, bytes.Clone(p))
	return len(p), nil
}

func TestWireAmplificationAcrossRoutes(t *testing.T) {
	pc := &recordedSocket{}
	s, err := Wrap(pc, [identity.NodeIDSize]byte{}, "")
	if err != nil {
		t.Fatal(err)
	}
	write := s.Writer(false, [identity.NodeIDSize]byte{})
	old := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:4662"))
	next := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:5000"))
	p := append([]byte{0xc3}, make([]byte, 1199)...)

	if err := write(p, old, true); err != nil || len(pc.out) == 0 {
		t.Fatalf("validated path: %v, %d records", err, len(pc.out))
	}
	pc.out = nil
	if err := write(p, next, false); err != nil || len(pc.out) != 0 {
		t.Fatalf("new route inherited validation: %v, %d records", err, len(pc.out))
	}
	route, _ := udpAddr(next)
	const inbound = 500
	s.addCredit(route, inbound, time.Now())
	for range 3 {
		if err := write(p, next, false); err != nil {
			t.Fatal(err)
		}
	}
	total := 0
	for _, wire := range pc.out {
		if len(wire) > InitialWireLimit {
			t.Errorf("UDP payload = %d", len(wire))
		}
		total += len(wire)
	}
	if total < len(p)+overhead || total > 3*inbound {
		t.Fatalf("wire bytes = %d after receiving %d", total, inbound)
	}
}

func TestFragmentFallback(t *testing.T) {
	pc := &recordedSocket{}
	s, _ := Wrap(pc, [identity.NodeIDSize]byte{}, "")
	now := time.Now()
	s.clock = func() time.Time { return now }
	w := sender{socket: s}
	addr := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:4662"))
	p := append([]byte{0xc3}, make([]byte, 1199)...)
	ids := make(map[byte]bool)
	for attempt := range 3 {
		now = now.Add(300 * time.Millisecond) // a probe timeout later
		pc.out = nil
		if err := w.write(p, addr, true); err != nil {
			t.Fatal(err)
		}
		if attempt == 2 {
			if len(pc.out) != 1 {
				t.Fatal("third transmission did not fall back to whole handshake")
			}
			k, body, ok := s.codec.open(pc.out[0], w.id, w.direction)
			if !ok || k != handshake || !bytes.Equal(body, p) {
				t.Fatal("whole handshake changed the packet")
			}
			continue
		}
		if len(pc.out) < 2 || len(pc.out) > 4 {
			t.Fatalf("%d pieces in attempt %d", len(pc.out), attempt)
		}
		k, body, ok := s.codec.open(pc.out[0], w.id, w.direction)
		if !ok || k != fragment || ids[body[0]] {
			t.Fatal("fragment ID reused within three seconds")
		}
		ids[body[0]] = true
	}
}

func TestUnsentFragmentsLeaveRetryAndIDAvailable(t *testing.T) {
	s, _ := Wrap(&recordedSocket{}, [identity.NodeIDSize]byte{}, "")
	w := sender{socket: s, direction: fromAcceptor}
	addr := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:4662"))
	p := append([]byte{0xc3}, make([]byte, 1199)...)
	if err := w.write(p, addr, false); err != nil {
		t.Fatal(err)
	}
	if w.attempts[0] != 0 || len(s.ids) != 0 {
		t.Fatal("a flight blocked by the wire budget consumed an attempt or a fragment ID")
	}
}

func TestMaximumDatagramStaysWithinWireLimit(t *testing.T) {
	pc := &recordedSocket{}
	s, _ := Wrap(pc, [identity.NodeIDSize]byte{}, "")
	w := sender{socket: s}
	addr := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:4662"))
	p := append([]byte{0xc3}, make([]byte, InitialWireLimit-overhead-1)...)
	if err := w.write(p, addr, true); err != nil {
		t.Fatal(err)
	}
	if len(pc.out) != 1 || len(pc.out[0]) > InitialWireLimit {
		t.Fatalf("near-limit handshake produced %d datagrams", len(pc.out))
	}
}

func TestCreditEvictionProtectsLiveRoute(t *testing.T) {
	s, _ := Wrap(&recordedSocket{}, [identity.NodeIDSize]byte{}, "")
	now := time.Now()
	path := netip.MustParseAddrPort("192.0.2.1:4662")
	s.addCredit(path, 500, now)
	if !s.reserve(path, 100, now, true) {
		t.Fatal("live route did not get its wire credit")
	}
	for i := range maxCreditAddresses {
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}), 4662)
		s.addCredit(addr, 100, now)
	}
	if !s.reserve(path, 100, now, true) {
		t.Fatal("a fresh source evicted a live route")
	}
	s.addCredit(netip.MustParseAddrPort("203.0.113.1:4662"), 100, now.Add(creditLifetime))
	if _, found := s.credit[path]; found {
		t.Fatal("expired live route was not reclaimed")
	}
}

func FuzzDatagramDecoder(f *testing.F) {
	id := vectorID(f)
	c, _ := newCodec("")
	f.Add([]byte{})
	f.Add(c.seal(nil, id, toAcceptor, [8]byte{}, data, nil, []byte{0x40}))
	f.Add(c.seal(nil, id, toAcceptor, [8]byte{}, fragment, []byte{1, 2}, []byte{0, 2, 0xc3}))
	f.Fuzz(func(t *testing.T, packet []byte) {
		k, body, ok := c.open(packet, id, toAcceptor)
		if !ok {
			return
		}
		// Invariants follow the wire format independently of the parser's
		// internal offsets.
		switch k {
		case data, handshake:
			if len(body) == 0 || len(body) > 1500 || (body[0] >= 128) != (k == handshake) {
				t.Fatalf("invalid QUIC body %x", body)
			}
		case fragment:
			if len(body) < 2 || body[1]%16 < 2 || body[1]/16 >= body[1]%16 {
				t.Fatalf("invalid fragment body %x", body)
			}
		case probe:
			if len(body) != 8 {
				t.Fatalf("invalid PROBE body %x", body)
			}
		}
	})
}

func TestGlobalReassemblyCaps(t *testing.T) {
	now := time.Now()
	key := fragmentKey{source: netip.MustParseAddrPort("192.0.2.1:1")}
	var a assembly
	one := make([]byte, maxQUICSize)
	for i := range maxIncompleteBytes/maxQUICSize + 1 {
		key.source = netip.AddrPortFrom(key.source.Addr(), uint16(i+1))
		a.add(key, 0, 2, one, maxQUICSize+15, now)
	}
	first := fragmentKey{source: netip.MustParseAddrPort("192.0.2.1:1")}
	if a.bytes > maxIncompleteBytes || a.byKey[first] != nil {
		t.Fatal("global byte limit did not evict the oldest incomplete message")
	}
	a = assembly{}
	for i := range maxIncomplete + 1 {
		key.source = netip.AddrPortFrom(key.source.Addr(), uint16(i%65535+1))
		key.id = byte(i / 65535)
		a.add(key, 0, 2, nil, overhead+2, now)
	}
	if a.order.Len() != maxIncomplete || a.byKey[first] != nil {
		t.Fatal("global message limit did not bound empty pieces")
	}
}

func TestSharedSocketDispatch(t *testing.T) {
	local := [16]byte{1}
	remote := [16]byte{2}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	s, err := Wrap(pc, local, "private")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Register(peer.LocalAddr().(*net.UDPAddr), remote)()
	var got [][]byte
	s.Legacy = func(_ netip.AddrPort, b []byte) { got = append(got, bytes.Clone(b)) }
	classic := [][]byte{{0xe3, 0x01}, bytes.Repeat([]byte{0x77}, 80)}
	for _, packet := range append(classic,
		s.codec.seal(nil, s.local, toAcceptor, [8]byte{}, probe, nil, []byte{1}),
		s.codec.seal(nil, identity.ObfID(remote), fromAcceptor, [8]byte{}, data, nil, []byte{0x41}),
		s.codec.seal(nil, s.local, toAcceptor, [8]byte{}, data, nil, []byte{0x42})) {
		if _, err := peer.WriteTo(packet, pc.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	var dst [1200]byte
	for _, b := range []byte{0x41, 0x42} {
		if n, _, err := s.ReadFrom(dst[:]); err != nil || n != 1 || dst[0] != b {
			t.Fatal(n, err, dst[0])
		}
	}
	if len(got) != 2 || !bytes.Equal(got[0], classic[0]) || !bytes.Equal(got[1], classic[1]) {
		t.Fatal(got)
	}
}

// Review T10b: on a dedicated socket (no legacy handler) a datagram whose
// salt[0] is an excluded value is still decoded (§4.3); a shared socket
// routes it to eD2K.
func TestExcludedSaltOnlyRoutesSharedSocket(t *testing.T) {
	for _, shared := range []bool{false, true} {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		s, _ := Wrap(pc, [16]byte{1}, "")
		var legacy int
		if shared {
			s.Legacy = func(netip.AddrPort, []byte) { legacy++ }
		}
		salt := randomSalt()
		salt[0] = 0xe3
		packets := [][]byte{
			s.codec.seal(nil, s.local, toAcceptor, salt, data, nil, []byte{0x42}),
			s.codec.seal(nil, s.local, toAcceptor, randomSalt(), data, nil, []byte{0x43}),
		}
		for _, packet := range packets {
			if _, err := peer.WriteTo(packet, pc.LocalAddr()); err != nil {
				t.Fatal(err)
			}
		}
		pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		var dst [1200]byte
		want := []byte{0x42, 0x43}
		if shared {
			want = want[1:]
		}
		for _, b := range want {
			if n, _, err := s.ReadFrom(dst[:]); err != nil || n != 1 || dst[0] != b {
				t.Fatalf("shared=%v: %d %v %x, want %x", shared, n, err, dst[0], b)
			}
		}
		if shared && legacy != 1 {
			t.Fatalf("legacy handler got %d datagrams", legacy)
		}
	}
}

// Review T4 (spec 4e1f73e §4.4): an attempt is a flight, so a flight of two
// datagrams counts once, and a datagram counts under its first packet type.
func TestFragmentAttemptsCountFlights(t *testing.T) {
	pc := &recordedSocket{}
	s, _ := Wrap(pc, [identity.NodeIDSize]byte{}, "")
	now := time.Now()
	s.clock = func() time.Time { return now }
	w := sender{socket: s}
	addr := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:4662"))
	handshakePacket := append([]byte{0xe3}, make([]byte, 599)...) // long header, type Handshake
	initialFirst := append([]byte{0xc3}, make([]byte, 599)...)    // Initial with a Handshake coalesced
	fragmented := func() bool {
		k, _, ok := s.codec.open(pc.out[0], w.id, w.direction)
		return ok && k == fragment
	}
	for flight := range 3 {
		for datagram := range 3 {
			pc.out = nil
			if err := w.write(handshakePacket, addr, true); err != nil {
				t.Fatal(err)
			}
			if got := fragmented(); got != (flight < 2) {
				t.Fatalf("flight %d datagram %d fragmented=%v", flight, datagram, got)
			}
			now = now.Add(time.Millisecond)
		}
		now = now.Add(300 * time.Millisecond)
	}
	if w.attempts[2] != 3 {
		t.Fatalf("Handshake flights counted %d", w.attempts[2])
	}
	pc.out = nil
	if err := w.write(initialFirst, addr, true); err != nil || !fragmented() || w.attempts[0] != 1 {
		t.Fatalf("Initial-first datagram: %v, attempts %v", err, w.attempts)
	}
}

// Review T13: resends a LAN probe timeout apart (a few ms) are separate
// attempts: a flight's window runs from its first datagram and never slides.
func TestFlightWindowDoesNotSlide(t *testing.T) {
	pc := &recordedSocket{}
	s, _ := Wrap(pc, [identity.NodeIDSize]byte{}, "")
	now := time.Now()
	s.clock = func() time.Time { return now }
	w := sender{socket: s}
	addr := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:4662"))
	handshakePacket := append([]byte{0xe3}, make([]byte, 599)...)
	for resend := range 3 {
		pc.out = nil
		if err := w.write(handshakePacket, addr, true); err != nil {
			t.Fatal(err)
		}
		k, _, _ := s.codec.open(pc.out[0], w.id, w.direction)
		if got := k == fragment; got != (resend < 2) {
			t.Fatalf("resend %d fragmented=%v", resend, got)
		}
		now = now.Add(flightWindow + time.Millisecond)
	}
	if w.attempts[2] != 3 {
		t.Fatalf("flights counted %d", w.attempts[2])
	}
}

// Spec 68fb333 §9.5 step 4: the binding tells whether a dial got any
// datagram under its key, PROBE not counted.
func TestAnsweredCountsDialDatagrams(t *testing.T) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	s, _ := Wrap(pc, [16]byte{1}, "")
	remote := [16]byte{2}
	addr := peer.LocalAddr().(*net.UDPAddr)
	release := s.Register(addr, remote)
	id := identity.ObfID(remote)
	for _, packet := range [][]byte{
		s.codec.seal(nil, id, fromAcceptor, randomSalt(), probe, nil, make([]byte, 8)),
		s.codec.seal(nil, id, fromAcceptor, randomSalt(), data, nil, []byte{0x42}),
	} {
		if _, err := peer.WriteTo(packet, pc.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	var dst [1200]byte
	if n, _, err := s.ReadFrom(dst[:]); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if got := s.Answered(addr, remote); got != 1 {
		t.Fatalf("answered %d", got)
	}
	release()
	if got := s.Answered(addr, remote); got != 0 {
		t.Fatalf("answered %d after release", got)
	}
}

// Review T8: with a legacy handler an ed3k datagram derives each candidate
// key once.
func TestLegacyRoutingDerivesKeysOnce(t *testing.T) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	s, _ := Wrap(pc, [16]byte{1}, "")
	defer s.Register(peer.LocalAddr().(*net.UDPAddr), [16]byte{2})()
	s.Legacy = func(netip.AddrPort, []byte) { t.Error("ed3k datagram handed to the legacy protocol") }
	var derived int
	keyHook = func() { derived++ }
	defer func() { keyHook = nil }()
	if _, err := peer.WriteTo(s.codec.seal(nil, s.local, toAcceptor, randomSalt(), data, nil, []byte{0x42}), pc.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	derived = 0
	pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	var dst [1200]byte
	if n, _, err := s.ReadFrom(dst[:]); err != nil || n != 1 || dst[0] != 0x42 {
		t.Fatal(n, err)
	}
	if derived != 2 { // the outbound key of that source, then our own
		t.Fatalf("%d key derivations for one datagram", derived)
	}
}

// Review T1: a refused source's new flow is dropped silently; its other
// packets still reach QUIC.
func TestRefusedNewFlowIsDropped(t *testing.T) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	s, _ := Wrap(pc, [16]byte{1}, "")
	var asked []netip.AddrPort
	s.RefuseNewFlow = func(source netip.AddrPort) bool { asked = append(asked, source); return true }
	for _, body := range [][]byte{{0xc3, 1}, {0xd3, 2}, {0xe3, 3}, {0x41}} { // Initial, 0-RTT, Handshake, short
		k := handshake
		if body[0]&0x80 == 0 {
			k = data
		}
		if _, err := peer.WriteTo(s.codec.seal(nil, s.local, toAcceptor, randomSalt(), k, nil, body), pc.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	var dst [1200]byte
	for _, want := range []byte{0xe3, 0x41} {
		if n, _, err := s.ReadFrom(dst[:]); err != nil || n == 0 || dst[0] != want {
			t.Fatalf("got %x (%d, %v), want %x", dst[0], n, err, want)
		}
	}
	if len(asked) != 2 || asked[0] != peer.LocalAddr().(*net.UDPAddr).AddrPort() {
		t.Fatalf("asked for %v", asked)
	}
}
