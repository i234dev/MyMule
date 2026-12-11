package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mymule/ed3k/identity"
	quic "mymule/ed3k/third_party/gen/quic"
	tls "mymule/ed3k/third_party/gen/tls"
)

// checkProfile asserts the negotiated values of §4.1 on an established Conn.
func checkProfile(t *testing.T, c *Conn) {
	t.Helper()
	cs := c.TLSState()
	if cs.Version != tls.VersionTLS13 {
		t.Errorf("TLS version %x", cs.Version)
	}
	if cs.CurveID != tls.X25519 {
		t.Errorf("group %v, want X25519", cs.CurveID)
	}
	if cs.NegotiatedProtocol != ALPN {
		t.Errorf("ALPN %q", cs.NegotiatedProtocol)
	}
	if len(cs.PeerCertificates) != 0 || cs.PeerRawPublicKey == nil {
		t.Errorf("peer authenticated by %d certificates, raw key %x", len(cs.PeerCertificates), cs.PeerRawPublicKey)
	}
	if st, ct, _ := CertTypes(cs); st != "rpk" || ct != "rpk" {
		t.Errorf("cert types %q/%q", st, ct)
	}
	if cs.DidResume {
		t.Error("handshake resumed a session")
	}
	if v := c.QUICVersion(); v != quic.Version1 {
		t.Errorf("QUIC version %v", v)
	}
	if c.qc.ConnectionState().Used0RTT {
		t.Error("0-RTT used")
	}
}

// roundTrip opens an exchange on a, echoes it on b, and checks the bytes.
func roundTrip(t *testing.T, a, b *Conn) {
	t.Helper()
	ctx := ctxT(t, 5*time.Second)
	msg := []byte("ed3k exchange")
	done := make(chan error, 1)
	go func() {
		s, err := b.AcceptStream(ctx)
		if err != nil {
			done <- err
			return
		}
		data, err := io.ReadAll(s)
		if err == nil {
			_, err = s.Write(data)
		}
		s.Close()
		done <- err
	}()
	s, err := a.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write(msg); err != nil {
		t.Fatal(err)
	}
	s.Close()
	got, err := io.ReadAll(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo %q", got)
	}
}

// dialAccept dials srv from tr expecting srv's node ID and returns both ends.
func dialAccept(t *testing.T, tr *Transport, srv *node) (client, server *Conn) {
	t.Helper()
	ctx := ctxT(t, 10*time.Second)
	type accepted struct {
		c   *Conn
		err error
	}
	acc := make(chan accepted, 1)
	go func() {
		c, err := srv.ln.Accept(ctx)
		acc <- accepted{c, err}
	}()
	c, err := tr.Dial(ctx, srv.addr(), srv.key.NodeID())
	if err != nil {
		t.Fatal(err)
	}
	s := <-acc
	if s.err != nil {
		t.Fatal(s.err)
	}
	return c, s.c
}

// TestMutualHandshake: each side learns the other's key and node ID after the
// handshake, in both directions over the same two sockets (each transport
// both listens and dials), and an exchange carries data.
func TestMutualHandshake(t *testing.T) {
	a := newNode(t, Config{})
	b := newNode(t, Config{})
	for _, dir := range []struct {
		name     string
		from, to *node
	}{{"a->b", a, b}, {"b->a", b, a}} {
		t.Run(dir.name, func(t *testing.T) {
			c, s := dialAccept(t, dir.from.tr, dir.to)
			if c.PeerNodeID() != dir.to.key.NodeID() || !c.PeerKey().Equal(dir.to.key.Public()) {
				t.Error("client did not get the server's identity")
			}
			if s.PeerNodeID() != dir.from.key.NodeID() || !s.PeerKey().Equal(dir.from.key.Public()) {
				t.Error("server did not get the client's identity")
			}
			if c.LocalAddr().String() != dir.from.addr().String() {
				t.Errorf("dial did not use the listening socket: %v vs %v", c.LocalAddr(), dir.from.addr())
			}
			checkProfile(t, c)
			checkProfile(t, s)
			roundTrip(t, c, s)
			roundTrip(t, s, c)
			// PeerKey hands out a copy.
			k := c.PeerKey()
			k[0] ^= 1
			if !c.PeerKey().Equal(dir.to.key.Public()) {
				t.Error("PeerKey returned the internal slice")
			}
			c.Close(CodeClosed, "")
			select {
			case <-s.Context().Done():
			case <-ctxT(t, time.Second).Done():
				t.Fatal("server did not observe the peer closing")
			}
		})
	}
}

// TestWrongPeer: the dialler expects another node ID. Dial fails with
// ErrWrongPeer, the server never receives the client's key (the client
// aborted at the server's Certificate, before sending its own), never
// accepts, and sees the TLS alert bad_certificate (no application close).
func TestWrongPeer(t *testing.T) {
	var kl keyLog
	setHooks(t, nil, nil, kl.hook)
	srv := newNode(t, Config{PlainQUICForInterop: true})
	cli := newNode(t, Config{PlainQUICForInterop: true})
	other := newKey(t)
	_, err := cli.tr.Dial(ctxT(t, 10*time.Second), srv.addr(), other.NodeID())
	if !errors.Is(err, ErrWrongPeer) {
		t.Fatalf("dial error %v, want ErrWrongPeer", err)
	}
	rerr := expectRejected(t, srv)
	if code := transportErrorCode(rerr); code != cryptoBadCertificate {
		t.Errorf("server saw %v (code %#x), want CRYPTO_ERROR bad_certificate", rerr, code)
	}
	var ae *quic.ApplicationError
	if errors.As(rerr, &ae) {
		t.Errorf("server got an application close: %v", ae)
	}
	expectNoAccept(t, srv, 500*time.Millisecond)
	if n := kl.serverSaw(); n != 0 {
		t.Fatalf("server received %d client key(s)", n)
	}
	if len(kl.client) != 1 || !kl.client[0].Equal(srv.key.Public()) {
		t.Fatalf("client saw %d server keys", len(kl.client))
	}
}

// TestClientWithoutRPK: a client that does not use the raw public key
// profile (an ordinary TLS 1.3 client: X.509 certificate types only, and no
// key of its own) is refused by the server inside TLS with
// unsupported_certificate, and the server never hands the connection out.
// (An RPK client sending an empty Certificate is answered with
// certificate_required: the fork's TestRPKClientWithoutKey covers it; its
// hook is not exported, so it is not reachable from here.)
func TestClientWithoutRPK(t *testing.T) {
	srv := newNode(t, Config{})
	cli := newNode(t, Config{})
	conf := baseTLSConfig()
	conf.InsecureSkipVerify = true // never reached: the server refuses first
	_, err := cli.tr.dialTLS(ctxT(t, 10*time.Second), srv.addr(), srv.key.NodeID(), conf)
	if code := transportErrorCode(err); code != cryptoUnsupportedCertificate {
		t.Errorf("client error %v (code %#x), want unsupported_certificate", err, code)
	}
	rerr := expectRejected(t, srv)
	if code := transportErrorCode(rerr); code != cryptoUnsupportedCertificate {
		t.Errorf("server error %v (code %#x), want unsupported_certificate", rerr, code)
	}
	expectNoAccept(t, srv, 500*time.Millisecond)
}

// TestClientHelloProfile: the ClientHello of a dialler, as parsed by the
// server on receipt: no server_name although the dialled IP is known, only
// X25519, only Ed25519, only TLS 1.3, only ed3k/1, raw public keys in both
// directions, and no pre_shared_key, psk_key_exchange_modes, early_data,
// session_ticket or signature_algorithms_cert.
func TestClientHelloProfile(t *testing.T) {
	var (
		mu    sync.Mutex
		hello *tls.ClientHelloInfo
	)
	setHooks(t, nil, func(isClient bool, c *tls.Config) {
		if !isClient {
			c.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				mu.Lock()
				hello = h
				mu.Unlock()
				return nil, nil
			}
		}
	}, nil)
	srv := newNode(t, Config{})
	cli := newNode(t, Config{})
	dialAccept(t, cli.tr, srv)
	mu.Lock()
	h := hello
	mu.Unlock()
	if h == nil {
		t.Fatal("no ClientHello seen")
	}
	if h.ServerName != "" {
		t.Errorf("server_name %q", h.ServerName)
	}
	if !slices.Equal(h.SupportedCurves, []tls.CurveID{tls.X25519}) {
		t.Errorf("groups %v", h.SupportedCurves)
	}
	if !slices.Equal(h.SignatureSchemes, []tls.SignatureScheme{tls.Ed25519}) {
		t.Errorf("signature schemes %v", h.SignatureSchemes)
	}
	if !slices.Equal(h.SupportedVersions, []uint16{tls.VersionTLS13}) {
		t.Errorf("versions %x", h.SupportedVersions)
	}
	if !slices.Equal(h.SupportedProtos, []string{ALPN}) {
		t.Errorf("ALPN %q", h.SupportedProtos)
	}
	for _, e := range []struct {
		typ     uint16
		name    string
		present bool
	}{
		{0, "server_name", false}, {41, "pre_shared_key", false}, {45, "psk_key_exchange_modes", false},
		{42, "early_data", false}, {35, "session_ticket", false}, {50, "signature_algorithms_cert", false},
		{19, "client_certificate_type", true}, {20, "server_certificate_type", true},
		{57, "quic_transport_parameters", true},
	} {
		if slices.Contains(h.Extensions, e.typ) != e.present {
			t.Errorf("extension %s (%d): present=%v, want %v", e.name, e.typ, !e.present, e.present)
		}
	}
}

// TestALPNMismatch: a client offering only another ALPN is refused with
// no_application_protocol.
func TestALPNMismatch(t *testing.T) {
	srv := newNode(t, Config{})
	cli := newNode(t, Config{})
	conf := ClientTLSConfig(cli.key, srv.key.NodeID())
	conf.NextProtos = []string{"ed3k/2"}
	_, err := cli.tr.dialTLS(ctxT(t, 10*time.Second), srv.addr(), srv.key.NodeID(), conf)
	if code := transportErrorCode(err); code != cryptoNoApplicationProto {
		t.Fatalf("dial error %v (code %#x), want no_application_protocol", err, code)
	}
	expectRejected(t, srv)
	expectNoAccept(t, srv, 500*time.Millisecond)
}

// TestRequireRetry: a server requiring Retry still completes the handshake,
// and the Retry really happened (the server's transport parameters carry
// retry_source_connection_id).
func TestRequireRetry(t *testing.T) {
	var ql qlogCollector
	setHooks(t, func(_ bool, c *quic.Config) { c.Tracer = ql.tracer }, nil, nil)
	srv := newNode(t, Config{RequireRetry: true})
	cli := newNode(t, Config{})
	c, s := dialAccept(t, cli.tr, srv)
	roundTrip(t, c, s)
	_, remote := ql.params(true)
	if len(remote) != 1 {
		t.Fatalf("client recorded %d server parameter sets", len(remote))
	}
	if remote[0].RetrySourceConnectionID.Len() == 0 {
		t.Fatal("no retry_source_connection_id: the server did not send Retry")
	}

	// Control: without RequireRetry there is no Retry.
	var ql2 qlogCollector
	setHooks(t, func(_ bool, c *quic.Config) { c.Tracer = ql2.tracer }, nil, nil)
	srv2 := newNode(t, Config{})
	dialAccept(t, cli.tr, srv2)
	if _, remote := ql2.params(true); len(remote) != 1 || remote[0].RetrySourceConnectionID.Len() != 0 {
		t.Fatal("control: unexpected Retry")
	}
}

// TestTransportParameters: both sides send max_idle_timeout 30 s,
// initial_max_streams_bidi 64 and initial_max_streams_uni 0, and see the
// same from the peer.
func TestTransportParameters(t *testing.T) {
	var ql qlogCollector
	setHooks(t, func(_ bool, c *quic.Config) { c.Tracer = ql.tracer }, nil, nil)
	srv := newNode(t, Config{})
	cli := newNode(t, Config{})
	dialAccept(t, cli.tr, srv)
	for _, isClient := range []bool{true, false} {
		local, remote := ql.params(isClient)
		if len(local) != 1 || len(remote) != 1 {
			t.Fatalf("client=%v: %d local, %d remote parameter sets", isClient, len(local), len(remote))
		}
		for _, p := range []struct {
			name string
			bidi int64
			uni  int64
			idle time.Duration
		}{
			{"sent", local[0].InitialMaxStreamsBidi, local[0].InitialMaxStreamsUni, local[0].MaxIdleTimeout},
			{"received", remote[0].InitialMaxStreamsBidi, remote[0].InitialMaxStreamsUni, remote[0].MaxIdleTimeout},
		} {
			if p.idle != 30*time.Second || p.bidi != 64 || p.uni != 0 {
				t.Errorf("client=%v %s: idle %v, bidi %d, uni %d", isClient, p.name, p.idle, p.bidi, p.uni)
			}
		}
	}
}

// TestStreamLimits: the peer may open 64 exchanges at once, no 65th until
// one closes; unidirectional streams are refused outright.
func TestStreamLimits(t *testing.T) {
	srv := newNode(t, Config{})
	cli := newNode(t, Config{})
	c, s := dialAccept(t, cli.tr, srv)
	ctx := ctxT(t, 10*time.Second)

	var streams []*Stream
	for i := range MaxPeerExchanges {
		st, err := c.qc.OpenStream()
		if err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
		if _, err := st.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		streams = append(streams, st)
	}
	var lim *quic.StreamLimitReachedError
	if _, err := c.qc.OpenStream(); !errors.As(err, &lim) {
		t.Fatalf("65th stream: %v, want StreamLimitReachedError", err)
	}
	if _, err := c.qc.OpenUniStream(); !errors.As(err, &lim) {
		t.Fatalf("unidirectional stream: %v, want StreamLimitReachedError", err)
	}
	// The server sees all 64.
	var accepted []*Stream
	for i := range MaxPeerExchanges {
		st, err := s.AcceptStream(ctx)
		if err != nil {
			t.Fatalf("accept %d: %v", i, err)
		}
		accepted = append(accepted, st)
	}
	// Closing one exchange on both sides raises the limit by one.
	streams[0].Close()
	if _, err := io.ReadAll(accepted[0]); err != nil {
		t.Fatal(err)
	}
	accepted[0].Close()
	if _, err := io.ReadAll(streams[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := c.OpenStream(ctxT(t, 5*time.Second)); err != nil {
		t.Fatalf("no new exchange after one closed: %v", err)
	}
	// The same limits hold for streams the server opens.
	for i := range MaxPeerExchanges {
		if _, err := s.qc.OpenStream(); err != nil {
			t.Fatalf("server stream %d: %v", i, err)
		}
	}
	if _, err := s.qc.OpenStream(); !errors.As(err, &lim) {
		t.Fatalf("server's 65th stream: %v", err)
	}
	if _, err := s.qc.OpenUniStream(); !errors.As(err, &lim) {
		t.Fatalf("server's unidirectional stream: %v", err)
	}
}

// recordingCache is a ClientSessionCache that records stored sessions.
type recordingCache struct{ puts atomic.Int32 }

func (r *recordingCache) Get(string) (*tls.ClientSessionState, bool) { return nil, false }
func (r *recordingCache) Put(_ string, cs *tls.ClientSessionState) {
	if cs != nil {
		r.puts.Add(1)
	}
}

// TestNoTicketNo0RTT: no session ticket reaches a client that would store
// one (its cache stays empty), nothing resumes, 0-RTT is not used. The
// second run also turns tickets on in the server's tls.Config: the fork's
// RPK mode (TLS-005) still issues none, so no ticket depends on our
// SessionTicketsDisabled alone. (No positive control is possible here: the
// fork never issues a ticket in RPK mode; its rpk_resumption_test covers the
// mechanism.)
func TestNoTicketNo0RTT(t *testing.T) {
	if !baseTLSConfig().SessionTicketsDisabled || baseTLSConfig().ClientSessionCache != nil {
		t.Fatal("profile allows tickets or a session cache")
	}
	for _, serverTickets := range []bool{false, true} {
		cache := &recordingCache{}
		setHooks(t, nil, func(isClient bool, c *tls.Config) {
			if isClient {
				c.ClientSessionCache = cache
				c.SessionTicketsDisabled = false
			} else if serverTickets {
				c.SessionTicketsDisabled = false
			}
		}, nil)
		srv := newNode(t, Config{})
		cli := newNode(t, Config{})
		c, s := dialAccept(t, cli.tr, srv)
		// A ticket would travel with HANDSHAKE_DONE, before the echoes.
		roundTrip(t, c, s)
		roundTrip(t, c, s)
		checkProfile(t, c)
		if got := cache.puts.Load(); got != 0 {
			t.Fatalf("server (tickets on: %v) issued %d session ticket(s)", serverTickets, got)
		}
	}
}

// TestCloseCode: an application close code reaches the peer.
func TestCloseCode(t *testing.T) {
	srv := newNode(t, Config{})
	cli := newNode(t, Config{})
	c, s := dialAccept(t, cli.tr, srv)
	s.Close(CodeDenied, "")
	select {
	case <-c.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("client not closed")
	}
	var ae *quic.ApplicationError
	if err := context.Cause(c.Context()); !errors.As(err, &ae) || !ae.Remote || ReadCloseCode(ae.ErrorCode) != CodeDenied {
		t.Fatalf("client saw %v", err)
	}
}

func TestReadCloseCode(t *testing.T) {
	for c := CloseCode(0); c <= 5; c++ {
		if ReadCloseCode(c) != c {
			t.Errorf("%d", c)
		}
	}
	for _, c := range []CloseCode{6, 0x100, 1 << 62} {
		if ReadCloseCode(c) != CodeProtocol {
			t.Errorf("%d does not read as PROTOCOL", c)
		}
	}
}

// TestDialAddress: only IP addresses with a port are dialled.
func TestDialAddress(t *testing.T) {
	cli := newNode(t, Config{})
	var id [identity.NodeIDSize]byte
	for _, a := range []*net.UDPAddr{
		nil,
		{Port: 4662},
		{IP: net.IPv4zero, Port: 4662},
		{IP: net.IPv6unspecified, Port: 4662},
		{IP: net.IPv4(224, 0, 0, 1), Port: 4662},
		{IP: net.IPv4(127, 0, 0, 1)},
	} {
		if _, err := cli.tr.Dial(ctxT(t, time.Second), a, id); err == nil {
			t.Errorf("dialled %v", a)
		}
	}
}

// TestPeerIdentityNeedsCompletedHandshake: no key from an incomplete state.
func TestPeerIdentityNeedsCompletedHandshake(t *testing.T) {
	if _, _, err := PeerIdentity(tls.ConnectionState{}); err == nil {
		t.Fatal("identity from an incomplete handshake")
	}
}

// TestCheckPeerKey: the TLS-time check refuses invalid keys and a wrong
// node ID.
func TestCheckPeerKey(t *testing.T) {
	k := newKey(t)
	id := k.NodeID()
	if err := checkPeerKey(true, k.Public(), &id); err != nil {
		t.Fatal(err)
	}
	if err := checkPeerKey(false, k.Public(), nil); err != nil {
		t.Fatal(err)
	}
	var other [identity.NodeIDSize]byte
	if err := checkPeerKey(true, k.Public(), &other); !errors.Is(err, ErrWrongPeer) {
		t.Fatal(err)
	}
	small := make(ed25519.PublicKey, 32)
	small[0] = 1 // the identity point: small order
	for _, bad := range []ed25519.PublicKey{nil, k.Public()[:31], small} {
		if checkPeerKey(false, bad, nil) == nil {
			t.Errorf("accepted %x", bad)
		}
	}
}
