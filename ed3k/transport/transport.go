package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"mymule/ed3k/identity"
	"mymule/ed3k/internal/obfs"
	quic "mymule/ed3k/third_party/gen/quic"
	tls "mymule/ed3k/third_party/gen/tls"
)

// Config holds the options of a Transport. The zero value is valid.
type Config struct {
	// LegacyUDP receives borrowed non-ed3k datagrams on a shared UDP socket.
	// It must return immediately and copy any data it retains.
	LegacyUDP func(netip.AddrPort, []byte)
	// Index and KnownIndex select the extended idle timeout of §11.
	Index      bool
	KnownIndex func([identity.NodeIDSize]byte) bool

	// NetworkName selects an ed3k network. An empty name selects the
	// public network. A configured name may contain secret bytes.
	NetworkName string

	// RequireRetry makes the listener answer every Initial with a Retry
	// packet (RFC 9000 §8.1.2) and serve only clients that repeat it with
	// the token (§4.1 allows it at any time). Diallers always accept Retry.
	RequireRetry bool

	// OnRejected, if set, is called once for every incoming connection
	// attempt that ended before Accept handed it out: a failed or timed-out
	// handshake, a handshake without a usable client key, or a refusal
	// by the connection budget. err says why.
	// The peer's key is never passed: it was not, or not yet, authenticated.
	// It runs on its own goroutine.
	OnRejected func(remote net.Addr, err error)
}

// Transport is one UDP socket serving both outgoing connections (Dial) and,
// after Listen, incoming ones, with one node key.
type Transport struct {
	qt     *quic.Transport
	udp    *obfs.Socket
	budget *connectionBudget
	key    *identity.NodeKey
	cfg    Config

	mu sync.Mutex
	ln *Listener
}

// NewTransport takes over the UDP socket pc. The transport's UDP binding
// serves both directions using the same node key and network.
func NewTransport(pc net.PacketConn, key *identity.NodeKey, cfg Config) (*Transport, error) {
	return newTransport(pc, key, cfg, false)
}

func newTransport(pc net.PacketConn, key *identity.NodeKey, cfg Config, plain bool) (*Transport, error) {
	if pc == nil || key == nil {
		return nil, errors.New("ed3k transport: nil PacketConn or node key")
	}
	if plain && cfg.NetworkName != "" {
		return nil, errors.New("ed3k transport: a named network requires the UDP binding")
	}
	t := &Transport{key: key, cfg: cfg}
	if !plain {
		var err error
		t.udp, err = obfs.Wrap(pc, key.NodeID(), cfg.NetworkName)
		if err != nil {
			return nil, err
		}
		t.udp.Legacy = cfg.LegacyUDP
		pc = t.udp
		t.budget = newConnectionBudget(key.NodeID(), cfg.NetworkName != "")
		t.udp.RefuseNewFlow = t.budget.refusesNewFlow
	}
	t.qt = &quic.Transport{Conn: pc, ConnContext: t.connContext}
	if cfg.RequireRetry {
		t.qt.VerifySourceAddress = func(net.Addr) bool { return true }
	}
	return t, nil
}

// Close closes every connection of the transport and its listener. It does
// not close the PacketConn given to NewTransport.
func (t *Transport) Close() error {
	return t.qt.Close()
}

// LocalAddr is the address of the socket.
func (t *Transport) LocalAddr() net.Addr { return t.qt.Conn.LocalAddr() }

// Probe is a reachability datagram. Match its nonce to a pending operation
// before using its source address.
type Probe = obfs.Probe

// Probes receives reachability datagrams from the ed3k UDP binding.
func (t *Transport) Probes() <-chan Probe {
	if t.udp == nil {
		return nil
	}
	return t.udp.Probes()
}

// SendProbe sends one reachability datagram for an authorized NAT operation.
func (t *Transport) SendProbe(to netip.AddrPort, peer [identity.NodeIDSize]byte, nonce uint64) error {
	if t.udp == nil {
		return errors.New("ed3k transport: reachability requires the UDP binding")
	}
	return t.udp.SendProbe(to, peer, nonce)
}

// attempt tracks one incoming connection between its first Initial and
// Accept, for Config.OnRejected.
type attempt struct {
	accepted    atomic.Bool
	handshakeAt time.Time // set before QUIC publishes the connection to Accept
}

type attemptKey struct{}

// connContext never refuses: a banned address is dropped silently by the
// UDP binding before QUIC sees its Initial (§4.6, review T1), where quic-go
// would answer a refusal here with CONNECTION_REFUSED.
func (t *Transport) connContext(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
	a := &attempt{}
	ctx = context.WithValue(ctx, attemptKey{}, a)
	if f := t.cfg.OnRejected; f != nil {
		remote := info.RemoteAddr
		go func() {
			<-ctx.Done()
			if !a.accepted.Load() {
				err := context.Cause(ctx)
				if err == nil {
					err = ctx.Err()
				}
				f(remote, err)
			}
		}()
	}
	return ctx, nil
}

// Listen starts accepting connections on the transport. Only one listener
// may exist at a time.
func (t *Transport) Listen() (*Listener, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ln != nil {
		return nil, errors.New("ed3k transport: already listening")
	}
	config := quicConfigFor(false)
	if t.cfg.Index {
		config.MaxIdleTimeout = 300 * time.Second
	}
	if t.udp != nil {
		config.NewDatagramWriter = func() quic.DatagramWriter {
			return t.udp.Writer(false, t.key.NodeID())
		}
		config.UnvalidatedDatagramSize = t.udp.UnvalidatedQUICSize
		config.OnIncomingHandshakeComplete = t.admitIncoming
	}
	ql, err := t.qt.Listen(tlsConfigHook(false, ServerTLSConfig(t.key)), config)
	if err != nil {
		return nil, err
	}
	t.ln = &Listener{t: t, ql: ql}
	return t.ln, nil
}

func (t *Transport) admitIncoming(qc *quic.Conn) error {
	_, id, err := PeerIdentity(qc.ConnectionState().TLS)
	if err != nil {
		return &quic.ApplicationError{ErrorCode: CodeNoKey}
	}
	if a, _ := qc.Context().Value(attemptKey{}).(*attempt); a != nil {
		a.handshakeAt = time.Now()
	}
	_, err = t.budget.connect(qc, id, true)
	return err
}

// Listen is NewTransport followed by Transport.Listen. Closing the returned
// listener closes the transport too (not pc).
func Listen(pc net.PacketConn, key *identity.NodeKey, cfg Config) (*Listener, error) {
	t, err := NewTransport(pc, key, cfg)
	if err != nil {
		return nil, err
	}
	ln, err := t.Listen()
	if err != nil {
		t.Close()
		return nil, err
	}
	ln.ownsTransport = true
	return ln, nil
}

// Listener hands out incoming connections whose handshake completed.
type Listener struct {
	t             *Transport
	ql            *quic.Listener
	ownsTransport bool
}

// Transport returns the transport the listener belongs to, to dial from the
// same socket.
func (l *Listener) Transport() *Transport { return l.t }

// Addr is the listening address.
func (l *Listener) Addr() net.Addr { return l.ql.Addr() }

// Accept waits for the next connection whose handshake completed: the
// client's key was received, its CertificateVerify and Finished verified.
// A completed handshake without a usable client key (unreachable with the
// RPK profile) is closed with NO_KEY and reported to OnRejected.
func (l *Listener) Accept(ctx context.Context) (*Conn, error) {
	for {
		qc, err := l.ql.Accept(ctx)
		if err != nil {
			return nil, err
		}
		a, _ := qc.Context().Value(attemptKey{}).(*attempt)
		c, err := newConn(qc)
		if err != nil {
			qc.CloseWithError(CodeNoKey, "")
			continue // OnRejected fires: a.accepted is still false
		}
		c.named = l.t.cfg.NetworkName != ""
		c.incoming = true
		if a != nil && !a.handshakeAt.IsZero() {
			// Set before the budget publishes c to other goroutines (PeerConn).
			c.handshakeAt = a.handshakeAt
		}
		if l.t.budget != nil {
			c.link = l.t.budget.lookup(qc)
			if c.link == nil || c.link.retired() {
				// It closed, or the budget retired it, while waiting in the
				// accept queue: nobody will use it (review W8).
				code := CodeClosed
				if c.link != nil && c.link.budget.banned(c.link.peer.id) {
					code = CodeDenied
				}
				qc.CloseWithError(code, "")
				continue
			}
			c.link.handle.Store(c)
		}
		if a != nil {
			a.accepted.Store(true)
		}
		return c, nil
	}
}

// Close stops accepting. Connections already accepted stay open unless the
// listener came from the package-level Listen, which closes the transport.
func (l *Listener) Close() error {
	err := l.ql.Close()
	l.t.mu.Lock()
	if l.t.ln == l {
		l.t.ln = nil
	}
	l.t.mu.Unlock()
	if l.ownsTransport {
		if terr := l.t.Close(); err == nil {
			err = terr
		}
	}
	return err
}

// Dial connects to addr, an IP address and port (never a host name), and
// authenticates the server as the node with ID expected. If the server
// presents another key after decoding the same network binding, the
// handshake aborts before our key is sent. A Retry is followed automatically.
func (t *Transport) Dial(ctx context.Context, addr *net.UDPAddr, expected [identity.NodeIDSize]byte) (*Conn, error) {
	if err := checkDialAddr(addr); err != nil {
		return nil, err
	}
	if t.budget != nil {
		finish, err := t.budget.beginDialMode(expected, addr, IsCheckDial(ctx))
		if err != nil {
			return nil, err
		}
		defer finish()
	}
	var wrongPeer atomic.Bool
	c, err := t.dialTLS(ctx, addr, expected, clientTLSConfig(t.key, expected, &wrongPeer))
	if err != nil && wrongPeer.Load() {
		return nil, fmt.Errorf("%w (%v): %v", ErrWrongPeer, addr, err)
	}
	return c, err
}

// DialHint is Dial for a peer known by the obf_id in its derived eD2K user
// hash (§14.2), the first 12 bytes of its node ID: enough to key the
// datagrams, and what the peer's key must start with, else ErrWrongPeer.
func (t *Transport) DialHint(ctx context.Context, addr *net.UDPAddr, obf [identity.ObfIDSize]byte) (*Conn, error) {
	if err := checkDialAddr(addr); err != nil {
		return nil, err
	}
	var id [identity.NodeIDSize]byte
	copy(id[:], obf[:])
	if t.budget != nil {
		finish, err := t.budget.beginDialMode(id, addr, false)
		if err != nil {
			return nil, err
		}
		defer finish()
	}
	var wrongPeer atomic.Bool
	c, err := t.dialTLS(ctx, addr, id, hintTLSConfig(t.key, obf, &wrongPeer))
	if err != nil && wrongPeer.Load() {
		return nil, fmt.Errorf("%w (%v): %v", ErrWrongPeer, addr, err)
	}
	return c, err
}

type checkDialKey struct{}

// WithCheckDial marks a dial as a one-off check of a peer (§10.2): it may
// go out while the peer's inbound connection lives in that family, and the
// two are then resolved as a simultaneous dial (§4.6).
func WithCheckDial(ctx context.Context) context.Context {
	return context.WithValue(ctx, checkDialKey{}, true)
}

// IsCheckDial reports a context marked by WithCheckDial.
func IsCheckDial(ctx context.Context) bool {
	check, _ := ctx.Value(checkDialKey{}).(bool)
	return check
}

func checkDialAddr(addr *net.UDPAddr) error {
	if addr == nil || addr.IP.To16() == nil || addr.Port <= 0 || addr.Port > 65535 {
		return errors.New("ed3k transport: dial needs an IP address and a port")
	}
	if addr.IP.IsUnspecified() || addr.IP.IsMulticast() {
		return fmt.Errorf("ed3k transport: cannot dial %v", addr.IP)
	}
	return nil
}

func (t *Transport) dialTLS(ctx context.Context, addr *net.UDPAddr, expected [identity.NodeIDSize]byte, tlsConf *tls.Config) (*Conn, error) {
	config := quicConfigFor(true)
	if t.cfg.Index || t.cfg.KnownIndex != nil && t.cfg.KnownIndex(expected) {
		config.MaxIdleTimeout = 300 * time.Second
	}
	var release func()
	if t.udp != nil {
		release = t.udp.Register(addr, expected)
		config.NewDatagramWriter = func() quic.DatagramWriter {
			return t.udp.Writer(true, expected)
		}
	}
	qc, err := t.qt.Dial(ctx, addr, tlsConfigHook(true, tlsConf), config)
	if err != nil {
		if release != nil {
			release()
		}
		var ae *quic.ApplicationError
		if t.budget != nil && errors.As(err, &ae) && ae.Remote && ae.ErrorCode == CodeBusy {
			t.budget.mu.Lock()
			t.budget.noteBusy(expected, t.budget.now())
			t.budget.mu.Unlock()
		}
		return nil, fmt.Errorf("ed3k transport: dial %v: %w", addr, err)
	}
	if release != nil {
		context.AfterFunc(qc.Context(), release)
	}
	c, err := newConn(qc)
	if err != nil {
		// Unreachable with the RPK profile (the server key is mandatory);
		// the handshake is complete, so the code is not lost (§4.1).
		qc.CloseWithError(CodeNoKey, "")
		return nil, err
	}
	c.named = t.cfg.NetworkName != ""
	if t.budget != nil {
		c.link, err = t.budget.connect(qc, c.id, false)
		if err != nil {
			var rejection *quic.ApplicationError
			code := CodeClosed
			if errors.As(err, &rejection) {
				code = rejection.ErrorCode
			} else if errors.Is(err, ErrPeerDenied) {
				code = CodeDenied
			}
			qc.CloseWithError(code, "")
			return nil, err
		}
		c.link.handle.Store(c)
	}
	return c, nil
}
