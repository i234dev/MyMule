package transport

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"mymule/ed3k/identity"
	quic "mymule/ed3k/third_party/gen/quic"
	"mymule/ed3k/third_party/gen/quic/qlog"
	"mymule/ed3k/third_party/gen/quic/qlogwriter"
	tls "mymule/ed3k/third_party/gen/tls"
)

func newKey(t *testing.T) *identity.NodeKey {
	t.Helper()
	k, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc
}

// rejection is one call of Config.OnRejected.
type rejection struct {
	addr net.Addr
	err  error
}

// node is a transport with a listener on loopback.
type node struct {
	key      *identity.NodeKey
	tr       *Transport
	ln       *Listener
	rejected chan rejection
}

func newNode(t *testing.T, cfg Config) *node {
	t.Helper()
	return newNodeWithMode(t, cfg, false)
}

func newNodeWithMode(t *testing.T, cfg Config, plain bool) *node {
	t.Helper()
	n := &node{key: newKey(t), rejected: make(chan rejection, 16)}
	cfg.OnRejected = func(a net.Addr, err error) { n.rejected <- rejection{a, err} }
	tr, err := newTransport(newUDP(t), n.key, cfg, plain)
	if err != nil {
		t.Fatal(err)
	}
	n.tr = tr
	ln, err := tr.Listen()
	if err != nil {
		t.Fatal(err)
	}
	n.ln = ln
	t.Cleanup(func() { ln.Close(); tr.Close() })
	return n
}

func (n *node) addr() *net.UDPAddr { return n.ln.Addr().(*net.UDPAddr) }

func ctxT(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

// setHooks installs test hooks and removes them at the end of the test.
// Tests in this package do not run in parallel.
func setHooks(t *testing.T, q func(bool, *quic.Config), tl func(bool, *tls.Config), seen func(bool, ed25519.PublicKey)) {
	testHookQUICConfig, testHookTLSConfig, testHookPeerKeySeen = q, tl, seen
	t.Cleanup(func() { testHookQUICConfig, testHookTLSConfig, testHookPeerKeySeen = nil, nil, nil })
}

// keyLog records which side saw which peer key at TLS time.
type keyLog struct {
	mu     sync.Mutex
	client []ed25519.PublicKey // keys seen by clients (server keys)
	server []ed25519.PublicKey // keys seen by servers (client keys)
}

func (l *keyLog) hook(isClient bool, pub ed25519.PublicKey) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if isClient {
		l.client = append(l.client, pub)
	} else {
		l.server = append(l.server, pub)
	}
}

func (l *keyLog) serverSaw() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.server)
}

// qlogCollector is a qlog Trace that keeps every event in memory.
type qlogCollector struct {
	mu     sync.Mutex
	traces []*memTrace
}

type memTrace struct {
	isClient bool
	mu       sync.Mutex
	events   []qlogwriter.Event
}

func (m *memTrace) AddProducer() qlogwriter.Recorder { return m }
func (m *memTrace) RecordEvent(e qlogwriter.Event) {
	m.mu.Lock()
	m.events = append(m.events, e)
	m.mu.Unlock()
}
func (m *memTrace) Close() error { return nil }

func (c *qlogCollector) tracer(_ context.Context, isClient bool, _ quic.ConnectionID) qlogwriter.Trace {
	m := &memTrace{isClient: isClient}
	c.mu.Lock()
	c.traces = append(c.traces, m)
	c.mu.Unlock()
	return m
}

// params returns the transport parameters recorded by the connections of
// one side: sent ones (Initiator local) and received ones.
func (c *qlogCollector) params(isClient bool) (local, remote []qlog.ParametersSet) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.traces {
		if m.isClient != isClient {
			continue
		}
		m.mu.Lock()
		for _, e := range m.events {
			if p, ok := e.(*qlog.ParametersSet); ok {
				e = *p
			}
			if p, ok := e.(qlog.ParametersSet); ok {
				if p.Initiator == qlog.InitiatorLocal {
					local = append(local, p)
				} else {
					remote = append(remote, p)
				}
			}
		}
		m.mu.Unlock()
	}
	return
}

// transportErrorCode returns the QUIC transport error code inside err, or -1.
func transportErrorCode(err error) int64 {
	var te *quic.TransportError
	if errors.As(err, &te) {
		return int64(te.ErrorCode)
	}
	return -1
}

// TLS alerts as QUIC CRYPTO_ERROR codes (RFC 9001 §4.8: 0x100 + alert).
const (
	cryptoBadCertificate         = 0x100 + 42
	cryptoCertificateRequired    = 0x100 + 116
	cryptoUnsupportedCertificate = 0x100 + 43
	cryptoNoApplicationProto     = 0x100 + 120
)

// expectRejected waits for one OnRejected call and returns its error.
func expectRejected(t *testing.T, n *node) error {
	t.Helper()
	select {
	case r := <-n.rejected:
		if r.err == nil {
			t.Fatal("OnRejected called with a nil error")
		}
		return r.err
	case <-time.After(10 * time.Second):
		t.Fatal("server never reported the rejected attempt")
	}
	return nil
}

// expectNoAccept checks that the listener hands out no connection.
func expectNoAccept(t *testing.T, n *node, d time.Duration) {
	t.Helper()
	c, err := n.ln.Accept(ctxT(t, d))
	if err == nil {
		t.Fatalf("server accepted a connection from %x", c.PeerNodeID())
	}
}
