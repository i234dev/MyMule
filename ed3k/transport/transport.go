package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"mymule/ed3k/identity"
	quic "mymule/ed3k/third_party/gen/quic"
	tls "mymule/ed3k/third_party/gen/tls"
)

// Config holds the options of a Transport. The zero value is valid.
type Config struct {
	// RequireRetry makes the listener answer every Initial with a Retry
	// packet (RFC 9000 §8.1.2) and serve only clients that repeat it with
	// the token (§4.1 allows it at any time). Diallers always accept Retry.
	RequireRetry bool

	// OnRejected, if set, is called once for every incoming connection
	// attempt that ended before Accept handed it out: a failed or timed-out
	// handshake, or a handshake without a usable client key. err says why.
	// The peer's key is never passed: it was not, or not yet, authenticated.
	// It runs on its own goroutine.
	OnRejected func(remote net.Addr, err error)
}

// Transport is one UDP socket serving both outgoing connections (Dial) and,
// after Listen, incoming ones, with one node key.
type Transport struct {
	qt  *quic.Transport
	key *identity.NodeKey
	cfg Config

	mu sync.Mutex
	ln *Listener
}

// NewTransport takes over pc (no other reader or writer may use it). pc is
// a *net.UDPConn today; phase 2 puts the quic-obfs layer in front of it.
func NewTransport(pc net.PacketConn, key *identity.NodeKey, cfg Config) (*Transport, error) {
	if pc == nil || key == nil {
		return nil, errors.New("ed3k transport: nil PacketConn or node key")
	}
	t := &Transport{key: key, cfg: cfg}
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

// attempt tracks one incoming connection between its first Initial and
// Accept, for Config.OnRejected.
type attempt struct{ accepted atomic.Bool }

type attemptKey struct{}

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
	ql, err := t.qt.Listen(tlsConfigHook(false, ServerTLSConfig(t.key)), quicConfigFor(false))
	if err != nil {
		return nil, err
	}
	t.ln = &Listener{t: t, ql: ql}
	return t.ln, nil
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
// presents another key the handshake is aborted with bad_certificate before
// our key is sent, and the error wraps ErrWrongPeer. A Retry from the server
// is followed automatically.
func (t *Transport) Dial(ctx context.Context, addr *net.UDPAddr, expected [identity.NodeIDSize]byte) (*Conn, error) {
	if err := checkDialAddr(addr); err != nil {
		return nil, err
	}
	var wrongPeer atomic.Bool
	c, err := t.dialTLS(ctx, addr, clientTLSConfig(t.key, expected, &wrongPeer))
	if err != nil && wrongPeer.Load() {
		return nil, fmt.Errorf("%w (%v): %v", ErrWrongPeer, addr, err)
	}
	return c, err
}

func checkDialAddr(addr *net.UDPAddr) error {
	if addr == nil || addr.IP == nil || addr.Port <= 0 || addr.Port > 65535 {
		return errors.New("ed3k transport: dial needs an IP address and a port")
	}
	if addr.IP.IsUnspecified() || addr.IP.IsMulticast() {
		return fmt.Errorf("ed3k transport: cannot dial %v", addr.IP)
	}
	return nil
}

func (t *Transport) dialTLS(ctx context.Context, addr *net.UDPAddr, tlsConf *tls.Config) (*Conn, error) {
	qc, err := t.qt.Dial(ctx, addr, tlsConfigHook(true, tlsConf), quicConfigFor(true))
	if err != nil {
		return nil, fmt.Errorf("ed3k transport: dial %v: %w", addr, err)
	}
	c, err := newConn(qc)
	if err != nil {
		// Unreachable with the RPK profile (the server key is mandatory);
		// the handshake is complete, so the code is not lost (§4.1).
		qc.CloseWithError(CodeNoKey, "")
		return nil, err
	}
	return c, nil
}
