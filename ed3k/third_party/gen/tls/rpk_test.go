// Added by the ed3k fork (not upstream Go); distributed under the same
// license as the rest of this package, found in the LICENSE file.

// ed3k TLS-003 tests: the raw public key profile, Go client against Go
// server over TCP loopback (net.Pipe can deadlock when a side aborts), with
// hostile peers built from the testingOnlyRPK* hooks.

package tls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const rpkALPN = "ed3k/1"

func rpkNewKey(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func rpkTestConfig(key crypto.Signer, verify func(ed25519.PublicKey) error) *Config {
	return &Config{
		MinVersion:    VersionTLS13,
		NextProtos:    []string{rpkALPN},
		RawPublicKeys: &RawPublicKeyConfig{PrivateKey: key, Verify: verify},
	}
}

// rpkExpect returns a Verify callback accepting only want and counting its
// calls in n.
func rpkExpect(want ed25519.PublicKey, n *atomic.Int32) func(ed25519.PublicKey) error {
	return func(got ed25519.PublicKey) error {
		n.Add(1)
		if !got.Equal(want) {
			return errors.New("not the expected peer")
		}
		return nil
	}
}

// rpkSigner hides the ed25519.PrivateKey type behind crypto.Signer.
type rpkSigner struct{ k ed25519.PrivateKey }

func (s rpkSigner) Public() crypto.PublicKey { return s.k.Public() }
func (s rpkSigner) Sign(r io.Reader, m []byte, o crypto.SignerOpts) ([]byte, error) {
	return s.k.Sign(r, m, o)
}

// rpkGarbageSigner presents a real public key but signs with random bytes.
type rpkGarbageSigner struct{ k ed25519.PrivateKey }

func (s rpkGarbageSigner) Public() crypto.PublicKey { return s.k.Public() }
func (s rpkGarbageSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	sig := make([]byte, ed25519.SignatureSize)
	rand.Read(sig[:32])
	return sig, nil
}

// rpkRecordConn records what is written through it.
type rpkRecordConn struct {
	net.Conn
	mu sync.Mutex
	w  bytes.Buffer
}

func (c *rpkRecordConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.w.Write(b)
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *rpkRecordConn) written() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.w.Bytes())
}

type rpkResult struct {
	clientErr, serverErr error
	client, server       ConnectionState
	clientWrote          []byte
}

// rpkRun runs one handshake over TCP loopback. After a successful
// handshake the server writes one byte that the client reads, so an alert
// the server sends after the client's last flight reaches clientErr.
func rpkRun(t *testing.T, clientConfig, serverConfig *Config) rpkResult {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	deadline := time.Now().Add(20 * time.Second)

	var res rpkResult
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			res.serverErr = err
			return
		}
		conn.SetDeadline(deadline)
		s := Server(conn, serverConfig)
		defer s.Close()
		res.serverErr = s.Handshake()
		if res.serverErr == nil {
			_, res.serverErr = s.Write([]byte{1})
		}
		res.server = s.ConnectionState()
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(deadline)
	rec := &rpkRecordConn{Conn: conn}
	c := Client(rec, clientConfig)
	res.clientErr = c.Handshake()
	if res.clientErr == nil {
		_, res.clientErr = io.ReadFull(c, make([]byte, 1))
	}
	res.client = c.ConnectionState()
	c.Close()
	<-done
	res.clientWrote = rec.written()
	return res
}

// rpkRecordTypes splits TLS records and returns (content type, length)
// pairs.
func rpkRecordTypes(t *testing.T, b []byte) (types []byte, lengths []int) {
	t.Helper()
	for len(b) > 0 {
		if len(b) < 5 {
			t.Fatalf("truncated record header %x", b)
		}
		n := int(b[3])<<8 | int(b[4])
		if len(b) < 5+n {
			t.Fatalf("truncated record")
		}
		types = append(types, b[0])
		lengths = append(lengths, n)
		b = b[5+n:]
	}
	return
}

// rpkAssertOnlyHelloAndAlert checks that the client wrote its ClientHello,
// possibly the compatibility ChangeCipherSpec, and exactly one encrypted
// record the size of an alert (2 bytes, content type, 16-byte tag): it never
// sent its Certificate.
func rpkAssertOnlyHelloAndAlert(t *testing.T, wrote []byte) {
	t.Helper()
	types, lengths := rpkRecordTypes(t, wrote)
	var hs, appData int
	for i, typ := range types {
		switch recordType(typ) {
		case recordTypeHandshake:
			hs++
		case recordTypeChangeCipherSpec:
		case recordTypeApplicationData:
			appData++
			if lengths[i] != 2+1+16 {
				t.Errorf("encrypted client record of %d bytes, want only an alert (19)", lengths[i])
			}
		default:
			t.Errorf("unexpected client record type %d", typ)
		}
	}
	if hs != 1 || appData != 1 {
		t.Errorf("client wrote %d plaintext handshake and %d encrypted records, want 1 and 1 (types %v)", hs, appData, types)
	}
}

func rpkWantErr(t *testing.T, side string, err error, substr string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), substr) {
		t.Errorf("%s error = %v, want one containing %q", side, err, substr)
	}
}

func rpkSetHook[T any](t *testing.T, p *T, v T) {
	var zero T
	*p = v
	t.Cleanup(func() { *p = zero })
}

func TestRPKHandshake(t *testing.T) {
	for _, tc := range []struct {
		name   string
		signer func(ed25519.PrivateKey) crypto.Signer
	}{
		{"ed25519.PrivateKey", func(k ed25519.PrivateKey) crypto.Signer { return k }},
		{"crypto.Signer", func(k ed25519.PrivateKey) crypto.Signer { return rpkSigner{k} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ck, sk := rpkNewKey(t), rpkNewKey(t)
			cpub, spub := ck.Public().(ed25519.PublicKey), sk.Public().(ed25519.PublicKey)
			var cn, sn atomic.Int32
			cc := rpkTestConfig(tc.signer(ck), rpkExpect(spub, &cn))
			cc.ServerName = "host.example" // ignored in RPK mode
			sc := rpkTestConfig(tc.signer(sk), rpkExpect(cpub, &sn))
			res := rpkRun(t, cc, sc)
			if res.clientErr != nil || res.serverErr != nil {
				t.Fatalf("client error %v, server error %v", res.clientErr, res.serverErr)
			}
			if !res.client.PeerRawPublicKey.Equal(spub) {
				t.Errorf("client PeerRawPublicKey = %x, want %x", res.client.PeerRawPublicKey, spub)
			}
			if !res.server.PeerRawPublicKey.Equal(cpub) {
				t.Errorf("server PeerRawPublicKey = %x, want %x", res.server.PeerRawPublicKey, cpub)
			}
			if cn.Load() != 1 || sn.Load() != 1 {
				t.Errorf("Verify calls: client %d, server %d, want 1 and 1", cn.Load(), sn.Load())
			}
			for side, s := range map[string]ConnectionState{"client": res.client, "server": res.server} {
				if s.Version != VersionTLS13 || s.CurveID != X25519 || s.NegotiatedProtocol != rpkALPN ||
					len(s.PeerCertificates) != 0 || s.DidResume || s.ServerName != "" ||
					s.testingOnlyPeerSignatureAlgorithm != Ed25519 {
					t.Errorf("%s state: version %x curve %v ALPN %q certs %d resumed %v SNI %q sigalg %v", side,
						s.Version, s.CurveID, s.NegotiatedProtocol, len(s.PeerCertificates), s.DidResume,
						s.ServerName, s.testingOnlyPeerSignatureAlgorithm)
				}
			}
		})
	}
}

// A peer that fails CertificateVerify never reaches Verify or ConnectionState.
func TestRPKPeerKeyNotExposedOnFailure(t *testing.T) {
	ck, sk := rpkNewKey(t), rpkNewKey(t)
	cpub, spub := ck.Public().(ed25519.PublicKey), sk.Public().(ed25519.PublicKey)

	for _, accept := range []bool{true, false} {
		name := "accepting policy"
		expectedClient, expectedServer := cpub, spub
		if !accept {
			name = "rejecting policy"
			expectedClient, expectedServer = spub, cpub
		}
		t.Run(name, func(t *testing.T) {
			t.Run("server signature", func(t *testing.T) {
				var cn, sn atomic.Int32
				res := rpkRun(t, rpkTestConfig(ck, rpkExpect(expectedServer, &cn)), rpkTestConfig(rpkGarbageSigner{sk}, rpkExpect(expectedClient, &sn)))
				rpkWantErr(t, "client", res.clientErr, "invalid signature by the peer raw public key")
				rpkWantErr(t, "server", res.serverErr, "error decrypting message")
				if cn.Load() != 0 || res.client.PeerRawPublicKey != nil {
					t.Errorf("client: Verify calls %d, PeerRawPublicKey %x", cn.Load(), res.client.PeerRawPublicKey)
				}
				rpkAssertOnlyHelloAndAlert(t, res.clientWrote)
			})
			t.Run("client signature", func(t *testing.T) {
				var cn, sn atomic.Int32
				res := rpkRun(t, rpkTestConfig(rpkGarbageSigner{ck}, rpkExpect(spub, &cn)), rpkTestConfig(sk, rpkExpect(expectedClient, &sn)))
				rpkWantErr(t, "server", res.serverErr, "invalid signature by the peer raw public key")
				rpkWantErr(t, "client", res.clientErr, "error decrypting message")
				if sn.Load() != 0 || res.server.PeerRawPublicKey != nil {
					t.Errorf("server: Verify calls %d, PeerRawPublicKey %x", sn.Load(), res.server.PeerRawPublicKey)
				}
			})
		})
	}
}

func TestRPKClientWithoutKey(t *testing.T) {
	rpkSetHook(t, &testingOnlyRPKEmptyClientCertificate, true)
	ck, sk := rpkNewKey(t), rpkNewKey(t)
	var cn, sn atomic.Int32
	res := rpkRun(t, rpkTestConfig(ck, rpkExpect(sk.Public().(ed25519.PublicKey), &cn)),
		rpkTestConfig(sk, rpkExpect(ck.Public().(ed25519.PublicKey), &sn)))
	rpkWantErr(t, "server", res.serverErr, "client did not send a raw public key")
	rpkWantErr(t, "client", res.clientErr, "certificate required")
	if sn.Load() != 0 || res.server.PeerRawPublicKey != nil {
		t.Errorf("server: Verify calls %d, PeerRawPublicKey %x", sn.Load(), res.server.PeerRawPublicKey)
	}
}

func TestRPKServerWithoutCertificateRequest(t *testing.T) {
	rpkSetHook(t, &testingOnlyRPKSkipCertificateRequest, true)
	ck, sk := rpkNewKey(t), rpkNewKey(t)
	var cn, sn atomic.Int32
	res := rpkRun(t, rpkTestConfig(ck, rpkExpect(sk.Public().(ed25519.PublicKey), &cn)),
		rpkTestConfig(sk, rpkExpect(ck.Public().(ed25519.PublicKey), &sn)))
	rpkWantErr(t, "client", res.clientErr, "server did not request the client's raw public key")
	if res.serverErr == nil {
		t.Error("server handshake succeeded")
	}
	if cn.Load() != 0 || res.client.PeerRawPublicKey != nil {
		t.Errorf("client: Verify calls %d, PeerRawPublicKey %x", cn.Load(), res.client.PeerRawPublicKey)
	}
	rpkAssertOnlyHelloAndAlert(t, res.clientWrote)
}

func TestRPKConfigErrors(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		mod  func(*Config)
		want string
	}{
		{"no Verify", func(c *Config) { c.RawPublicKeys.Verify = nil }, "Verify is required"},
		{"no PrivateKey", func(c *Config) { c.RawPublicKeys.PrivateKey = nil }, "PrivateKey is required"},
		{"ECDSA PrivateKey", func(c *Config) { c.RawPublicKeys.PrivateKey = ecKey }, "not an Ed25519 key"},
		{"MinVersion unset", func(c *Config) { c.MinVersion = 0 }, "requires MinVersion"},
		{"MinVersion TLS 1.2", func(c *Config) { c.MinVersion = VersionTLS12 }, "requires MinVersion"},
		{"MaxVersion TLS 1.2", func(c *Config) { c.MaxVersion = VersionTLS12 }, "requires MinVersion"},
		{"ECH", func(c *Config) {
			c.EncryptedClientHelloConfigList = []byte{0}
			c.EncryptedClientHelloKeys = []EncryptedClientHelloKey{{}}
		}, "Encrypted Client Hello"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ck, sk := rpkNewKey(t), rpkNewKey(t)
			cpub, spub := ck.Public().(ed25519.PublicKey), sk.Public().(ed25519.PublicKey)
			var cn, sn atomic.Int32

			t.Run("client", func(t *testing.T) {
				cc := rpkTestConfig(ck, rpkExpect(spub, &cn))
				tc.mod(cc)
				res := rpkRun(t, cc, rpkTestConfig(sk, rpkExpect(cpub, &sn)))
				rpkWantErr(t, "client", res.clientErr, tc.want)
				if res.serverErr == nil || len(res.clientWrote) != 0 {
					t.Errorf("server error %v, client wrote %d bytes", res.serverErr, len(res.clientWrote))
				}
			})
			t.Run("server", func(t *testing.T) {
				sc := rpkTestConfig(sk, rpkExpect(cpub, &sn))
				tc.mod(sc)
				res := rpkRun(t, rpkTestConfig(ck, rpkExpect(spub, &cn)), sc)
				rpkWantErr(t, "server", res.serverErr, tc.want)
				rpkWantErr(t, "client", res.clientErr, "internal error")
			})
			if cn.Load() != 0 || sn.Load() != 0 {
				t.Errorf("Verify called: client %d, server %d", cn.Load(), sn.Load())
			}
		})
	}
}

func TestRPKX509ServerRPKClient(t *testing.T) {
	ck := rpkNewKey(t)
	var cn atomic.Int32
	sc := &Config{
		MinVersion:   VersionTLS13,
		NextProtos:   []string{rpkALPN},
		Certificates: []Certificate{testEd25519Cert},
		Time:         testTime,
	}
	res := rpkRun(t, rpkTestConfig(ck, rpkExpect(nil, &cn)), sc)
	rpkWantErr(t, "client", res.clientErr, "server did not select raw public keys")
	rpkWantErr(t, "server", res.serverErr, "unsupported certificate")
	if cn.Load() != 0 || res.client.PeerRawPublicKey != nil || len(res.client.PeerCertificates) != 0 {
		t.Errorf("client: Verify calls %d, state %+v", cn.Load(), res.client)
	}
	rpkAssertOnlyHelloAndAlert(t, res.clientWrote)
}

func TestRPKX509ClientRPKServer(t *testing.T) {
	sk := rpkNewKey(t)
	var sn atomic.Int32
	t.Run("X.509 client", func(t *testing.T) {
		cc := testConfigClient.Clone()
		cc.MinVersion = VersionTLS13
		cc.NextProtos = []string{rpkALPN}
		cc.InsecureSkipVerify = true
		res := rpkRun(t, cc, rpkTestConfig(sk, rpkExpect(nil, &sn)))
		rpkWantErr(t, "server", res.serverErr, "client did not offer raw public keys in both directions")
		rpkWantErr(t, "client", res.clientErr, "unsupported certificate")
	})
	for _, tc := range []struct {
		name string
		mod  func(*clientHelloMsg)
	}{
		{"only server_certificate_type", func(m *clientHelloMsg) { m.clientCertTypes = nil }},
		{"only client_certificate_type", func(m *clientHelloMsg) { m.serverCertTypes = nil }},
		{"X.509 offered for the server", func(m *clientHelloMsg) { m.serverCertTypes = []uint8{certificateTypeX509} }},
		{"no Ed25519 signatures", func(m *clientHelloMsg) { m.supportedSignatureAlgorithms = []SignatureScheme{ECDSAWithP256AndSHA256} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rpkSetHook(t, &testingOnlyRPKModifyClientHello, tc.mod)
			ck := rpkNewKey(t)
			var cn atomic.Int32
			res := rpkRun(t, rpkTestConfig(ck, rpkExpect(sk.Public().(ed25519.PublicKey), &cn)), rpkTestConfig(sk, rpkExpect(nil, &sn)))
			if res.serverErr == nil || res.clientErr == nil {
				t.Fatalf("handshake succeeded: client %v, server %v", res.clientErr, res.serverErr)
			}
			if cn.Load() != 0 {
				t.Error("client saw a server key")
			}
		})
	}
	if sn.Load() != 0 {
		t.Errorf("server Verify called %d times", sn.Load())
	}
}

func TestRPKServerNotConfirming(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(*encryptedExtensionsMsg)
		want string
	}{
		{"no server_certificate_type", func(ee *encryptedExtensionsMsg) { ee.hasServerCertType = false }, "did not select raw public keys"},
		{"no client_certificate_type", func(ee *encryptedExtensionsMsg) { ee.hasClientCertType = false }, "did not select raw public keys"},
		{"neither", func(ee *encryptedExtensionsMsg) { ee.hasServerCertType, ee.hasClientCertType = false, false }, "did not select raw public keys"},
		{"server X.509", func(ee *encryptedExtensionsMsg) { ee.serverCertType = certificateTypeX509 }, "not offered"},
		{"client X.509", func(ee *encryptedExtensionsMsg) { ee.clientCertType = certificateTypeX509 }, "not offered"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rpkSetHook(t, &testingOnlyRPKModifyEncryptedExtensions, tc.mod)
			ck, sk := rpkNewKey(t), rpkNewKey(t)
			var cn, sn atomic.Int32
			res := rpkRun(t, rpkTestConfig(ck, rpkExpect(sk.Public().(ed25519.PublicKey), &cn)),
				rpkTestConfig(sk, rpkExpect(ck.Public().(ed25519.PublicKey), &sn)))
			rpkWantErr(t, "client", res.clientErr, tc.want)
			if res.serverErr == nil || cn.Load() != 0 || sn.Load() != 0 {
				t.Errorf("server error %v, Verify calls client %d server %d", res.serverErr, cn.Load(), sn.Load())
			}
			rpkAssertOnlyHelloAndAlert(t, res.clientWrote)
		})
	}
}

// TestRPKWrongPeer: the client's Verify rejects the server's key; the client
// aborts with bad_certificate before sending its own key.
func TestRPKWrongPeer(t *testing.T) {
	ck, sk, other := rpkNewKey(t), rpkNewKey(t), rpkNewKey(t)
	var cn, sn atomic.Int32
	res := rpkRun(t, rpkTestConfig(ck, rpkExpect(other.Public().(ed25519.PublicKey), &cn)),
		rpkTestConfig(sk, rpkExpect(ck.Public().(ed25519.PublicKey), &sn)))
	rpkWantErr(t, "client", res.clientErr, "peer raw public key rejected: not the expected peer")
	rpkWantErr(t, "server", res.serverErr, "remote error: tls: bad certificate")
	if cn.Load() != 1 {
		t.Errorf("client Verify calls %d, want 1", cn.Load())
	}
	if sn.Load() != 0 || res.server.PeerRawPublicKey != nil || res.client.PeerRawPublicKey != nil {
		t.Errorf("server received the client's key: Verify calls %d, %x", sn.Load(), res.server.PeerRawPublicKey)
	}
	rpkAssertOnlyHelloAndAlert(t, res.clientWrote)
	if bytes.Contains(res.clientWrote, ck.Public().(ed25519.PublicKey)) {
		t.Error("the client's public key appears in its traffic")
	}
}

func TestRPKALPNMismatch(t *testing.T) {
	ck, sk := rpkNewKey(t), rpkNewKey(t)
	var cn, sn atomic.Int32
	sc := rpkTestConfig(sk, rpkExpect(ck.Public().(ed25519.PublicKey), &sn))
	sc.NextProtos = []string{"other/1"}
	res := rpkRun(t, rpkTestConfig(ck, rpkExpect(sk.Public().(ed25519.PublicKey), &cn)), sc)
	rpkWantErr(t, "server", res.serverErr, "unsupported application protocols")
	rpkWantErr(t, "client", res.clientErr, "no application protocol")
	if cn.Load() != 0 || sn.Load() != 0 {
		t.Errorf("Verify calls client %d server %d", cn.Load(), sn.Load())
	}
}

// rpkCaptureClientHello returns the first TLS record a client with config
// sends.
func rpkCaptureClientHello(t *testing.T, config *Config) []byte {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			got <- nil
			return
		}
		body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
		if _, err := io.ReadFull(conn, body); err != nil {
			got <- nil
			return
		}
		got <- append(hdr, body...)
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	c := Client(conn, config)
	c.Handshake() // fails: the listener closes after the first record
	c.Close()
	rec := <-got
	if rec == nil {
		t.Fatal("no ClientHello record received")
	}
	return rec
}

// rpkReader is a minimal big-endian reader for parsing captured bytes
// independently of the package's own parser.
type rpkReader struct {
	t *testing.T
	b []byte
}

func (r *rpkReader) bytes(n int) []byte {
	r.t.Helper()
	if len(r.b) < n {
		r.t.Fatalf("truncated: want %d bytes, have %d", n, len(r.b))
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}
func (r *rpkReader) u8() int  { return int(r.bytes(1)[0]) }
func (r *rpkReader) u16() int { b := r.bytes(2); return int(b[0])<<8 | int(b[1]) }
func (r *rpkReader) u24() int { b := r.bytes(3); return int(b[0])<<16 | int(b[1])<<8 | int(b[2]) }
func (r *rpkReader) sub(n int) *rpkReader {
	return &rpkReader{r.t, r.bytes(n)}
}
func (r *rpkReader) u16s() []int {
	var v []int
	for len(r.b) > 0 {
		v = append(v, r.u16())
	}
	return v
}
func (r *rpkReader) done() {
	r.t.Helper()
	if len(r.b) != 0 {
		r.t.Fatalf("%d trailing bytes: %x", len(r.b), r.b)
	}
}

// rpkParseClientHelloExtensions parses a captured ClientHello record byte by
// byte and returns its extensions in order.
func rpkParseClientHelloExtensions(t *testing.T, rec []byte) (types []int, exts map[int][]byte, suites []int) {
	t.Helper()
	r := &rpkReader{t, rec}
	if typ, vers := r.u8(), r.u16(); typ != 22 || (vers != 0x0301 && vers != 0x0303) {
		t.Fatalf("record type %d version %x", typ, vers)
	}
	rr := r.sub(r.u16())
	r.done()
	if typ := rr.u8(); typ != 1 {
		t.Fatalf("handshake type %d, want ClientHello", typ)
	}
	h := rr.sub(rr.u24())
	rr.done()
	if v := h.u16(); v != 0x0303 {
		t.Errorf("legacy_version %x", v)
	}
	h.bytes(32)   // random
	h.sub(h.u8()) // legacy_session_id
	suites = h.sub(h.u16()).u16s()
	if comp := h.sub(h.u8()); len(comp.b) != 1 || comp.b[0] != 0 {
		t.Errorf("compression methods %x", comp.b)
	}
	e := h.sub(h.u16())
	h.done()
	exts = make(map[int][]byte)
	for len(e.b) > 0 {
		typ := e.u16()
		body := e.bytes(e.u16())
		if _, dup := exts[typ]; dup {
			t.Errorf("extension %d twice", typ)
		}
		types = append(types, typ)
		exts[typ] = body
	}
	return
}

func TestRPKClientHelloOnTheWire(t *testing.T) {
	ck, sk := rpkNewKey(t), rpkNewKey(t)
	var cn atomic.Int32
	cc := rpkTestConfig(ck, rpkExpect(sk.Public().(ed25519.PublicKey), &cn))
	cc.ServerName = "host.example"
	rpkCheckClientHelloOnTheWire(t, rpkCaptureClientHello(t, cc))
}

// rpkCheckClientHelloOnTheWire checks a captured raw public key ClientHello
// against Protocol.md §4.1 and the TLS-003/TLS-005 profile.
func rpkCheckClientHelloOnTheWire(t *testing.T, rec []byte) {
	t.Helper()
	types, exts, suites := rpkParseClientHelloExtensions(t, rec)
	for _, s := range suites {
		if s>>8 != 0x13 {
			t.Errorf("cipher suite %04x is not a TLS 1.3 suite", s)
		}
	}
	body := func(typ int) *rpkReader {
		b, ok := exts[typ]
		if !ok {
			t.Fatalf("extension %d missing (have %v)", typ, types)
		}
		return &rpkReader{t, b}
	}
	for _, absent := range []struct {
		typ  int
		name string
	}{
		{0, "server_name"}, {50, "signature_algorithms_cert"}, {41, "pre_shared_key"},
		{45, "psk_key_exchange_modes"}, {42, "early_data"}, {5, "status_request"},
		{18, "signed_certificate_timestamp"}, {35, "session_ticket"}, {0xfe0d, "encrypted_client_hello"},
	} {
		if _, ok := exts[absent.typ]; ok {
			t.Errorf("ClientHello carries %s (%d)", absent.name, absent.typ)
		}
	}
	if bytes.Contains(rec, []byte("host.example")) {
		t.Error("ServerName appears in the ClientHello")
	}

	r := body(10) // supported_groups
	if g := r.sub(r.u16()).u16s(); !slices.Equal(g, []int{0x001d}) {
		t.Errorf("supported_groups %x, want [X25519]", g)
	}
	r.done()

	r = body(51) // key_share
	shares := r.sub(r.u16())
	r.done()
	if g := shares.u16(); g != 0x001d {
		t.Errorf("key share group %x, want X25519", g)
	}
	if n := len(shares.bytes(shares.u16())); n != 32 {
		t.Errorf("X25519 key share of %d bytes", n)
	}
	if len(shares.b) != 0 {
		t.Errorf("more than one key share: %x", shares.b)
	}

	r = body(13) // signature_algorithms
	if s := r.sub(r.u16()).u16s(); !slices.Equal(s, []int{0x0807}) {
		t.Errorf("signature_algorithms %x, want [ed25519]", s)
	}
	r.done()

	r = body(16) // ALPN
	protos := r.sub(r.u16())
	r.done()
	if p := string(protos.bytes(protos.u8())); p != rpkALPN || len(protos.b) != 0 {
		t.Errorf("ALPN %q + %x, want only %q", p, protos.b, rpkALPN)
	}

	r = body(43) // supported_versions
	vs := r.sub(r.u8())
	r.done()
	if v := vs.u16s(); !slices.Equal(v, []int{0x0304}) {
		t.Errorf("supported_versions %x, want [TLS 1.3]", v)
	}

	for _, typ := range []int{19, 20} {
		r = body(typ)
		if l := r.bytes(r.u8()); !bytes.Equal(l, []byte{2}) {
			t.Errorf("extension %d lists %v, want [RawPublicKey]", typ, l)
		}
		r.done()
	}
}

func TestRPKCloneConfig(t *testing.T) {
	var n atomic.Int32
	c := rpkTestConfig(rpkNewKey(t), rpkExpect(nil, &n))
	c2 := c.Clone()
	if c2.RawPublicKeys == nil || c2.RawPublicKeys == c.RawPublicKeys {
		t.Fatal("Clone did not copy RawPublicKeys")
	}
	if !c2.RawPublicKeys.PrivateKey.(ed25519.PrivateKey).Equal(c.RawPublicKeys.PrivateKey) {
		t.Error("Clone changed PrivateKey")
	}
	c2.RawPublicKeys.Verify(nil)
	if n.Load() != 1 {
		t.Error("Clone did not copy Verify")
	}
	c2.RawPublicKeys.Verify = nil
	if c.RawPublicKeys.Verify == nil {
		t.Error("changing the clone changed the original")
	}
	if (&Config{}).Clone().RawPublicKeys != nil {
		t.Error("Clone invented a profile")
	}
}

// TestRPKOffIsUpstream: without RawPublicKeys nothing of the profile shows.
func TestRPKOffIsUpstream(t *testing.T) {
	var offered atomic.Bool
	rpkSetHook(t, &testingOnlyRPKModifyClientHello, func(m *clientHelloMsg) {
		offered.Store(m.clientCertTypes != nil || m.serverCertTypes != nil)
	})
	serverState, clientState, err := testHandshake(t, testConfigClient.Clone(), testConfigServer.Clone())
	if err != nil {
		t.Fatal(err)
	}
	if offered.Load() || serverState.PeerRawPublicKey != nil || clientState.PeerRawPublicKey != nil {
		t.Error("raw public key profile active without RawPublicKeys")
	}
}

func TestRPKUnsolicitedCertTypeInEncryptedExtensions(t *testing.T) {
	for _, mod := range []struct {
		name string
		f    func(*encryptedExtensionsMsg)
	}{
		{"server_certificate_type", func(ee *encryptedExtensionsMsg) { ee.hasServerCertType, ee.serverCertType = true, 0 }},
		{"client_certificate_type", func(ee *encryptedExtensionsMsg) { ee.hasClientCertType, ee.clientCertType = true, 2 }},
	} {
		t.Run(mod.name, func(t *testing.T) {
			rpkSetHook(t, &testingOnlyRPKModifyEncryptedExtensions, mod.f)
			clientConfig := testConfigClient.Clone()
			clientConfig.MinVersion = VersionTLS13
			_, _, err := testHandshake(t, clientConfig, testConfigServer.Clone())
			rpkWantErr(t, "handshake", err, "unsolicited certificate type")
		})
	}
}

// rpkSPKI returns the Ed25519 SubjectPublicKeyInfo of pub.
func rpkSPKI(pub []byte) []byte { return append(slices.Clone(ed25519SPKIPrefix), pub...) }

// TestRPKPeerCertificateForms feeds Certificate contents directly to the
// peer key extraction.
func TestRPKPeerCertificateForms(t *testing.T) {
	pub := rpkNewKey(t).Public().(ed25519.PublicKey)
	withParams := append([]byte{0x30, 0x2c, 0x30, 0x07, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x05, 0x00, 0x03, 0x21, 0x00}, pub...)
	x25519 := append([]byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00}, pub...)
	for _, tc := range []struct {
		name string
		msg  certificateMsgTLS13
		ok   bool
	}{
		{"valid", certificateMsgTLS13{certificate: Certificate{Certificate: [][]byte{rpkSPKI(pub)}}}, true},
		{"no entry", certificateMsgTLS13{}, false},
		{"two entries", certificateMsgTLS13{certificate: Certificate{Certificate: [][]byte{rpkSPKI(pub), rpkSPKI(pub)}}}, false},
		{"bare key", certificateMsgTLS13{certificate: Certificate{Certificate: [][]byte{pub}}}, false},
		{"31-byte key", certificateMsgTLS13{certificate: Certificate{Certificate: [][]byte{
			append([]byte{0x30, 0x29, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x20, 0x00}, pub[:31]...)}}}, false},
		{"trailing byte", certificateMsgTLS13{certificate: Certificate{Certificate: [][]byte{append(rpkSPKI(pub), 0)}}}, false},
		{"Ed25519 with NULL parameters", certificateMsgTLS13{certificate: Certificate{Certificate: [][]byte{withParams}}}, false},
		{"X25519 key", certificateMsgTLS13{certificate: Certificate{Certificate: [][]byte{x25519}}}, false},
		{"X.509 certificate", certificateMsgTLS13{certificate: Certificate{Certificate: testEd25519Cert.Certificate}}, false},
		{"OCSP staple", certificateMsgTLS13{ocspStapling: true, certificate: Certificate{
			Certificate: [][]byte{rpkSPKI(pub)}, OCSPStaple: []byte{1}}}, false},
		{"SCT", certificateMsgTLS13{scts: true, certificate: Certificate{
			Certificate: [][]byte{rpkSPKI(pub)}, SignedCertificateTimestamps: [][]byte{{1}}}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Conn{conn: rpkDiscardConn{}, config: &Config{}}
			got, err := c.rpkPeerKey(&tc.msg)
			if (err == nil) != tc.ok {
				t.Fatalf("rpkPeerKey error = %v, want ok %v", err, tc.ok)
			}
			if tc.ok && !got.Equal(pub) {
				t.Errorf("key %x, want %x", got, pub)
			}
		})
	}
}

func TestRPKConnectionStateCopiesPeerKey(t *testing.T) {
	pub := rpkNewKey(t).Public().(ed25519.PublicKey)
	c := &Conn{peerRawPublicKey: slices.Clone(pub), config: &Config{}}
	state := c.ConnectionState()
	state.PeerRawPublicKey[0] ^= 0xff
	if got := c.ConnectionState().PeerRawPublicKey; !got.Equal(pub) {
		t.Errorf("ConnectionState returned an aliased key: %x, want %x", got, pub)
	}
}

func TestRPKGetConfigForClient(t *testing.T) {
	ck, sk := rpkNewKey(t), rpkNewKey(t)
	var cn, sn atomic.Int32
	cc := rpkTestConfig(ck, rpkExpect(sk.Public().(ed25519.PublicKey), &cn))
	sc := rpkTestConfig(sk, rpkExpect(ck.Public().(ed25519.PublicKey), &sn))
	t.Run("replacement profile", func(t *testing.T) {
		initial := sc.Clone()
		initial.RawPublicKeys.PrivateKey = rpkNewKey(t)
		initial.GetConfigForClient = func(*ClientHelloInfo) (*Config, error) { return sc, nil }
		res := rpkRun(t, cc, initial)
		if res.clientErr != nil || res.serverErr != nil {
			t.Fatalf("client %v, server %v", res.clientErr, res.serverErr)
		}
	})
	t.Run("missing replacement profile", func(t *testing.T) {
		initial := sc.Clone()
		initial.GetConfigForClient = func(*ClientHelloInfo) (*Config, error) {
			return &Config{MinVersion: VersionTLS13, Certificates: []Certificate{testEd25519Cert}}, nil
		}
		res := rpkRun(t, cc, initial)
		rpkWantErr(t, "server", res.serverErr, "GetConfigForClient cannot disable RawPublicKeys")
	})
}

func TestRPKClientHelloSnapshotsProfile(t *testing.T) {
	config := rpkTestConfig(rpkNewKey(t), func(ed25519.PublicKey) error { return nil })
	c := Client(nil, config)
	if _, _, _, err := c.makeClientHello(); err != nil {
		t.Fatal(err)
	}
	if c.rpk == nil || c.rpk == config.RawPublicKeys {
		t.Fatal("ClientHello retained the caller's raw public key profile")
	}
}

func TestRPKServerNameAcknowledgment(t *testing.T) {
	ck, sk := rpkNewKey(t), rpkNewKey(t)
	var cn, sn atomic.Int32
	cc := rpkTestConfig(ck, rpkExpect(sk.Public().(ed25519.PublicKey), &cn))
	sc := rpkTestConfig(sk, rpkExpect(ck.Public().(ed25519.PublicKey), &sn))
	t.Run("server omits acknowledgment", func(t *testing.T) {
		rpkSetHook(t, &testingOnlyRPKModifyClientHello, func(m *clientHelloMsg) {
			m.serverName = "example.test"
		})
		rpkSetHook(t, &testingOnlyRPKModifyEncryptedExtensions, func(m *encryptedExtensionsMsg) {
			if m.serverNameAck {
				t.Error("RPK server acknowledged server_name")
			}
		})
		res := rpkRun(t, cc, sc)
		if res.clientErr != nil || res.serverErr != nil {
			t.Fatalf("client %v, server %v", res.clientErr, res.serverErr)
		}
	})
	t.Run("client rejects unsolicited acknowledgment", func(t *testing.T) {
		rpkSetHook(t, &testingOnlyRPKModifyEncryptedExtensions, func(m *encryptedExtensionsMsg) {
			m.serverNameAck = true
		})
		res := rpkRun(t, cc, sc)
		rpkWantErr(t, "client", res.clientErr, "unexpected server_name acknowledgment")
		rpkAssertOnlyHelloAndAlert(t, res.clientWrote)
	})
}
