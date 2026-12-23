package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"mymule/ed3k/identity"
	quic "mymule/ed3k/third_party/gen/quic"
	tls "mymule/ed3k/third_party/gen/tls"
)

// Stream is an exchange (§4.1, T4): one bidirectional QUIC stream.
type Stream = quic.Stream

// Conn is an ed3k connection whose handshake completed: the peer's key and
// node ID are authenticated (its CertificateVerify and Finished verified).
type Conn struct {
	qc          *quic.Conn
	pub         ed25519.PublicKey
	id          [identity.NodeIDSize]byte
	link        *connectionLink
	handshakeAt time.Time
	named       bool
	incoming    bool
	attached    atomic.Value // attachment
	helloStream atomic.Bool  // stream 0 taken by OpenHelloStream or AcceptHelloStream
}

type attachment struct{ v any }

// newConn wraps a QUIC connection once its handshake completed; only then is
// the peer key read (rule 9).
func newConn(qc *quic.Conn) (*Conn, error) {
	select {
	case <-qc.HandshakeComplete():
	default:
		return nil, errHandshakeIncomplete
	}
	pub, id, err := PeerIdentity(qc.ConnectionState().TLS)
	if err != nil {
		return nil, err
	}
	return &Conn{qc: qc, pub: pub, id: id, handshakeAt: time.Now()}, nil
}

var errHandshakeIncomplete = errors.New("ed3k transport: handshake not complete")

// PeerKey returns a copy of the peer's authenticated Ed25519 public key.
func (c *Conn) PeerKey() ed25519.PublicKey { return bytes.Clone(c.pub) }

// PeerNodeID returns the peer's authenticated node ID (§6.1).
func (c *Conn) PeerNodeID() [identity.NodeIDSize]byte { return c.id }

// NamedNetwork reports whether the connection belongs to a named network
// (§4.3), where private addresses are acceptable (§8.2 (8)).
func (c *Conn) NamedNetwork() bool { return c.named }

// Superseded is closed once this connection lost to a duplicate in its
// family (§4.6). The node that opened a file stream or another exchange
// meant to stay open on it opens it anew on the kept connection at once;
// this one closes with CLOSED once no exchange is open, 5 s after it lost
// at the earliest and 60 s at the latest. If the kept connection closes
// within those first 5 s, this one serves again (Current reports it, and
// the channel stays closed); if it closes later, this one closes too. A
// connection outside the budget never loses.
func (c *Conn) Superseded() <-chan struct{} {
	if c.link == nil {
		return nil
	}
	return c.link.lost
}

// Kept returns, once this connection lost to a duplicate (Superseded is
// closed), the connection kept for the same peer and address family, for the
// opener of a file stream or other long exchange to open it anew there. It
// returns nil while this connection has not lost, when the kept connection
// closed (this one then serves again, or closes), or while the kept one is still
// waiting in the accept queue: callers retry shortly. The result never
// equals c.
func (c *Conn) Kept() *Conn {
	if c.link == nil {
		return nil
	}
	select {
	case <-c.link.lost:
	default:
		return nil
	}
	if kept := c.link.budget.current(c.link.peer); kept != c {
		return kept
	}
	return nil
}

// Current reports whether c is, now, the connection kept with its peer in
// its family: the one new exchanges go on. A losing duplicate is not, unless
// it serves again because the kept one closed first. A closed connection is
// not; one outside the budget always is while open.
func (c *Conn) Current() bool {
	if c.qc.Context().Err() != nil {
		return false
	}
	return c.link == nil || c.link.budget.current(c.link.peer) == c
}

// Incoming reports whether the peer opened this connection.
func (c *Conn) Incoming() bool { return c.incoming }

// Attach stores one value with the connection, e.g. the session built on it,
// for whoever finds the connection through Transport.PeerConn or Kept.
func (c *Conn) Attach(v any) { c.attached.Store(attachment{v}) }

// Attached returns the value given to Attach, or nil.
func (c *Conn) Attached() any {
	a, _ := c.attached.Load().(attachment)
	return a.v
}

// HandshakeTime returns when the authenticated QUIC handshake completed.
func (c *Conn) HandshakeTime() time.Time { return c.handshakeAt }

// ExpectHello sends PROTOCOL if the transport idles while Hello is pending.
// Call the returned function once the peer's Hello has been verified.
func (c *Conn) ExpectHello() func() { return c.qc.CloseOnIdleTimeout(CodeProtocol) }

// Ping sends a transport liveness probe, for example to keep a reserved relay.
func (c *Conn) Ping() { c.qc.Ping() }

// Busy reports open exchanges on the connection, either side's (§10.2: a
// check dial beside it waits for them).
func (c *Conn) Busy() bool { return c.qc.HasOpenBidiStreams() }

// errHelloStream reports a second call for the Hello stream.
var errHelloStream = errors.New("ed3k transport: Hello stream already taken")

// OpenHelloStream opens stream 0 for the Hello exchange (§5.5). Hello is
// connection setup, not a new exchange: it goes out also on a connection
// that lost a duplicate resolution (§4.6) before its Hello, so a dial that
// loses the tie still proves the peer (the §10.2 check of a dialled-in
// contact needs it). Only the first call of OpenHelloStream or
// AcceptHelloStream on a connection may succeed; later exchanges use
// OpenStream and AcceptStream.
func (c *Conn) OpenHelloStream(ctx context.Context) (*Stream, error) {
	if !c.helloStream.CompareAndSwap(false, true) {
		return nil, errHelloStream
	}
	return c.qc.OpenStreamSync(ctx)
}

// AcceptHelloStream waits for the peer's stream 0 (see OpenHelloStream),
// also on a connection that lost a duplicate resolution.
func (c *Conn) AcceptHelloStream(ctx context.Context) (*Stream, error) {
	if !c.helloStream.CompareAndSwap(false, true) {
		return nil, errHelloStream
	}
	return c.qc.AcceptStream(ctx)
}

// OpenStream opens an exchange, waiting while the peer's limit of open
// exchanges is reached.
func (c *Conn) OpenStream(ctx context.Context) (*Stream, error) {
	if c.link == nil {
		return c.qc.OpenStreamSync(ctx)
	}
	return gatedStream(ctx, c.link.open.context(), c.qc.OpenStreamSync)
}

// AcceptStream waits for the next exchange the peer opens. A losing
// connection can still accept already in-flight exchanges during the grace period.
func (c *Conn) AcceptStream(ctx context.Context) (*Stream, error) {
	if c.link == nil {
		return c.qc.AcceptStream(ctx)
	}
	return gatedStream(ctx, c.link.accept.context(), c.qc.AcceptStream)
}

func gatedStream(ctx, gate context.Context, next func(context.Context) (*Stream, error)) (*Stream, error) {
	if cause := context.Cause(gate); cause != nil {
		return nil, cause
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := context.AfterFunc(gate, func() { cancel(context.Cause(gate)) })
	defer stop()
	stream, err := next(ctx)
	if cause := context.Cause(gate); cause != nil {
		if stream != nil {
			stream.CancelRead(0)
			stream.CancelWrite(0)
		}
		return nil, cause
	}
	return stream, err
}

// Close closes the connection with one of the §4.1 close codes.
func (c *Conn) Close(code CloseCode, reason string) error {
	return c.qc.CloseWithError(code, reason)
}

// Context is done when the connection is closed; context.Cause tells why
// (a *quic.ApplicationError carries the peer's close code).
func (c *Conn) Context() context.Context { return c.qc.Context() }

// LocalAddr is our address on the connection.
func (c *Conn) LocalAddr() net.Addr { return c.qc.LocalAddr() }

// RemoteAddr is the peer's address.
func (c *Conn) RemoteAddr() net.Addr { return c.qc.RemoteAddr() }

// TLSState returns the TLS state of the completed handshake.
func (c *Conn) TLSState() tls.ConnectionState { return c.qc.ConnectionState().TLS }

// QUICVersion returns the negotiated QUIC version.
func (c *Conn) QUICVersion() quic.Version { return c.qc.ConnectionState().Version }
