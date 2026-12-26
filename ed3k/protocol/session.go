package protocol

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/identity"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/transport"
)

// Session is an authenticated ed3k connection after both sides exchanged
// their Hello. Its request and accept operations may run concurrently.
type Session struct {
	conn      *transport.Conn
	peer      *wire.Hello
	initiated bool
	bodies    *bodyBudget

	mu        sync.Mutex
	malformed [8]time.Time
	next      int
}

// Dial authenticates the expected peer and exchanges Hello before returning.
// The connection may lose a simultaneous dial (§4.6) before or during its
// Hello: the Hello still completes, which proves the peer at addr (the
// §10.2 check of a dialled-in contact needs it), and the session is
// returned. Its requests then go over the kept connection (see Request).
func Dial(ctx context.Context, t *transport.Transport, addr *net.UDPAddr, expected [identity.NodeIDSize]byte, hello *wire.Hello) (*Session, error) {
	local, err := prepareHello(hello)
	if err != nil {
		return nil, err
	}
	conn, err := t.Dial(ctx, addr, expected)
	if err != nil {
		return nil, err
	}
	return exchangeHello(ctx, conn, local, true)
}

// DialHint is Dial for a peer known by its obf_id only (transport.DialHint).
func DialHint(ctx context.Context, t *transport.Transport, addr *net.UDPAddr, obf [identity.ObfIDSize]byte, hello *wire.Hello) (*Session, error) {
	local, err := prepareHello(hello)
	if err != nil {
		return nil, err
	}
	conn, err := t.DialHint(ctx, addr, obf)
	if err != nil {
		return nil, err
	}
	return exchangeHello(ctx, conn, local, true)
}

// PeerHello returns a copy of the peer's Hello. A present advertised endpoint
// in the connection's family uses the observed peer IP and its advertised port.
func (s *Session) PeerHello() *wire.Hello { return proto.CloneOf(s.peer) }

// Initiated reports whether this node opened the authenticated session.
func (s *Session) Initiated() bool { return s.initiated }

// PeerNodeID returns the identity proven by the transport handshake.
func (s *Session) PeerNodeID() [identity.NodeIDSize]byte { return s.conn.PeerNodeID() }

// PeerKey returns the Ed25519 key authenticated by the transport.
func (s *Session) PeerKey() ed25519.PublicKey { return s.conn.PeerKey() }

// RemoteAddr returns the peer's transport address.
func (s *Session) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

// Context is done when the underlying connection closes.
func (s *Session) Context() context.Context { return s.conn.Context() }

// Ping sends a QUIC packet for a session that must remain alive.
func (s *Session) Ping() { s.conn.Ping() }

// Busy reports open exchanges on the connection, either side's.
func (s *Session) Busy() bool { return s.conn.Busy() }

// Superseded is closed once the connection lost to a duplicate (§4.6,
// transport.Conn.Superseded); nil when it never can.
func (s *Session) Superseded() <-chan struct{} {
	if s.conn == nil {
		return nil
	}
	return s.conn.Superseded()
}

// Close ends the connection with CLOSED.
func (s *Session) Close() error { return s.conn.Close(transport.CodeClosed, "") }

// ErrNotSuperseded is returned by Kept for a session that has not lost.
var ErrNotSuperseded = errors.New("ed3k: session has not lost to a duplicate")

// ErrServeHere is returned by Kept when the kept connection closed first and
// this session's connection serves the peer again (§4.6): go on here.
var ErrServeHere = errors.New("ed3k: kept connection closed; this session serves again")

// ErrSessionClosed is returned by Kept when this session's connection closed.
var ErrSessionClosed = errors.New("ed3k: session closed")

// keptPoll is how often Kept and WaitPeerSession look for a session's Hello.
const keptPoll = 20 * time.Millisecond

// Kept waits until the session on the connection kept in place of this one
// (§4.6) has exchanged Hello, and returns it. It fails with
// ErrNotSuperseded while this session has not lost, with ErrServeHere when
// the kept one closed and this one serves again, with ErrSessionClosed once
// this one closed, or with ctx's cause.
func (s *Session) Kept(ctx context.Context) (*Session, error) {
	lost := s.conn.Superseded()
	if lost == nil {
		return nil, ErrNotSuperseded
	}
	select {
	case <-lost:
	default:
		return nil, ErrNotSuperseded
	}
	ticker := time.NewTicker(keptPoll)
	defer ticker.Stop()
	for {
		if kept := s.conn.Kept(); kept != nil {
			if session, _ := kept.Attached().(*Session); session != nil && session.Context().Err() == nil {
				return session, nil
			}
		} else if s.conn.Context().Err() != nil {
			return nil, ErrSessionClosed
		} else if s.conn.Current() {
			return nil, ErrServeHere
		}
		select {
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-ticker.C:
		}
	}
}

// Current reports whether this session's connection is the one kept with
// the peer in its family (see transport.Conn.Current).
func (s *Session) Current() bool { return s.conn.Current() }

// PeerSession returns the live session on the connection t keeps with the
// peer in one address family, whichever side opened it and whatever its
// remote address (§4.6: it carries the requests of both sides; §10.2: a
// KadRequest goes over an inbound connection too). Nil when there is none,
// or while the kept connection is still in the accept queue or exchanging
// Hello: WaitPeerSession waits for those.
//
// The session returned is the one new exchanges go on. It is a losing
// duplicate only when it serves again because the kept connection closed
// first (Superseded is then closed but Current is true): callers test
// Current, not Superseded.
func PeerSession(t *transport.Transport, id [identity.NodeIDSize]byte, ipv4 bool) *Session {
	conn := t.PeerConn(id, ipv4)
	if conn == nil {
		return nil
	}
	session, _ := conn.Attached().(*Session)
	if session == nil || session.Context().Err() != nil || !session.Current() {
		return nil
	}
	return session
}

// WaitPeerSession is PeerSession, waiting while the kept connection is
// still in the accept queue or exchanging Hello: at most until ctx ends, or
// the Hello deadline of the connection (30 s after its handshake). Nil when
// there is no such connection, or it closed.
func WaitPeerSession(ctx context.Context, t *transport.Transport, id [identity.NodeIDSize]byte, ipv4 bool) *Session {
	ticker := time.NewTicker(keptPoll)
	defer ticker.Stop()
	for {
		if session := PeerSession(t, id, ipv4); session != nil {
			return session
		}
		conn := t.PeerConn(id, ipv4)
		switch {
		case conn != nil && conn.Context().Err() == nil:
			if _, ok := conn.Attached().(*Session); ok || time.Since(conn.HandshakeTime()) > helloTimeout {
				return nil // Hello done but session gone, or Hello never came.
			}
		case !t.PeerConnecting(id, ipv4):
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// RemoteError is an Error answer from the peer (§5.6).
type RemoteError struct {
	Code       wire.Error_Code
	RetryAfter time.Duration
}

func (e *RemoteError) Error() string { return fmt.Sprintf("ed3k: peer replied %s", e.Code) }

// RetryDelay returns the advertised delay or the section's default. A zero
// sectionDefault selects the common default of one minute.
func (e *RemoteError) RetryDelay(sectionDefault time.Duration) time.Duration {
	if e.RetryAfter != 0 {
		return e.RetryAfter
	}
	if sectionDefault > 0 {
		return sectionDefault
	}
	return time.Minute
}

func decodeRemoteError(frame Frame) error {
	msg := new(wire.Error)
	if err := frame.Decode(msg); err != nil {
		return err
	}
	code := msg.GetCode()
	if code < wire.Error_UNKNOWN || code > wire.Error_DENIED {
		code = wire.Error_UNKNOWN
	}
	return &RemoteError{Code: code, RetryAfter: time.Duration(min(msg.GetRetryAfter(), 24*60*60)) * time.Second}
}

// Request sends one request, half-closes, and decodes the peer's answer into
// answer. An Error answer is returned as *RemoteError. Set allowCompression
// to false if the message carries secrets alongside third-party content.
func (s *Session) Request(ctx context.Context, request, answer proto.Message, allowCompression bool) error {
	return s.RequestChecked(ctx, request, answer, allowCompression, nil)
}

// RequestChecked passes the original answer bytes to check before accepting it.
func (s *Session) RequestChecked(ctx context.Context, request, answer proto.Message, allowCompression bool, check func([]byte) error) error {
	if !requestAnswerType(TypeOf(request)) || !requestAnswerType(TypeOf(answer)) {
		return ErrUnsupported
	}
	stream, err := s.conn.OpenStream(ctx)
	if errors.Is(err, transport.ErrConnectionDraining) {
		// This connection lost a simultaneous dial (§4.6): nothing new
		// opens on it, the request goes over the kept one (review W1).
		kept, keptErr := s.Kept(ctx)
		switch {
		case keptErr == nil:
			return kept.RequestChecked(ctx, request, answer, allowCompression, check)
		case errors.Is(keptErr, ErrServeHere):
			stream, err = s.conn.OpenStream(ctx)
		}
	}
	if err != nil {
		return err
	}
	stop := setStreamDeadline(ctx, stream, time.Time{})
	defer stop()
	if err := sendAndClose(stream, request, allowCompression); err != nil {
		reset(stream)
		return err
	}
	frame, err := s.readFrame(stream)
	defer frame.release()
	if err == nil {
		switch frame.Type {
		case TypeError:
			err = decodeRemoteError(frame)
			var remote *RemoteError
			if errors.As(err, &remote) {
				finishRead(stream)
				return err
			}
		case TypeHello:
			err = ErrMalformed
		default:
			err = frame.DecodeChecked(answer, check)
		}
	}
	if err != nil {
		s.recordReadError(err)
		reset(stream)
		return err
	}
	finishRead(stream)
	return nil
}

// Handler receives one request after Hello. Returning ErrUnsupported,
// ErrMalformed, or a RemoteError sends the corresponding Error answer.
// Other errors reset the exchange. A nil Handler rejects every request type.
type Handler func(context.Context, Frame) (proto.Message, error)

// requestTimeout bounds reading a request and writing its answer (a variable
// only for tests).
var requestTimeout = 30 * time.Second

// ServeOne accepts and handles one request/answer exchange. It discards bytes
// following the request. Handlers should observe ctx during their work.
func (s *Session) ServeOne(ctx context.Context, handler Handler) error {
	return s.ServeExchange(ctx, handler, nil)
}

// FileHandler continues an exchange that opened with a FileRequest or SlotOffer.
type FileHandler func(context.Context, *transport.Stream, Frame) error

// ServeExchange dispatches long-lived file streams and ordinary requests.
func (s *Session) ServeExchange(ctx context.Context, handler Handler, files FileHandler) error {
	stream, err := s.conn.AcceptStream(ctx)
	if err != nil {
		return err
	}
	return s.serveStream(ctx, stream, handler, files)
}

// Serve dispatches peer-initiated exchanges concurrently for the lifetime of
// the session, up to the transport's bidirectional stream limit.
func (s *Session) Serve(ctx context.Context, handler Handler, files FileHandler) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	pending := make(chan struct{}, 64)
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case pending <- struct{}{}:
		}
		stream, err := s.conn.AcceptStream(ctx)
		if err != nil {
			return err
		}
		go func() {
			defer func() { <-pending }()
			_ = s.serveStream(ctx, stream, handler, files)
		}()
	}
}

func (s *Session) serveStream(ctx context.Context, stream *transport.Stream, handler Handler, files FileHandler) error {
	readBy := stream.OpenedAt().Add(requestTimeout)
	stop := setStreamDeadline(ctx, stream, readBy)
	defer stop()
	frame, err := s.readFrame(stream)
	// The request keeps its room until its answer is sent (review W3).
	defer frame.release()
	if err == nil && (frame.Type == TypeFileRequest || frame.Type == TypeSlotOffer) && files != nil {
		deadline, _ := ctx.Deadline()
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		_ = stream.SetReadDeadline(deadline)
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		err := files(ctx, stream, frame)
		if err != nil {
			s.recordReadError(err)
			reset(stream)
		}
		return err
	}
	if err == nil && frame.Type == TypeError {
		err := decodeRemoteError(frame)
		reset(stream)
		if errors.Is(err, ErrMalformed) {
			s.recordReadError(err)
			return err
		}
		return nil // Never answer an Error with an Error.
	}
	var answer proto.Message
	if err == nil {
		switch {
		case frame.Type == TypeHello:
			err = ErrMalformed
		case handler == nil || !requestAnswerType(frame.Type):
			err = ErrUnsupported
		default:
			answer, err = handler(ctx, frame)
		}
	}
	if err != nil {
		if s.recordReadError(err) || frame.Type == TypeError {
			reset(stream)
			return err
		}
		var response *RemoteError
		switch {
		case errors.Is(err, ErrMalformed):
			answer = &wire.Error{Code: wire.Error_MALFORMED}
		case errors.Is(err, ErrUnsupported):
			answer = &wire.Error{Code: wire.Error_UNSUPPORTED}
		case errors.Is(err, ErrBodyBudget):
			answer = &wire.Error{Code: wire.Error_BUSY} // §5.2 bounding memory
		case errors.As(err, &response):
			seconds := min(max(response.RetryAfter, 0), 24*time.Hour) / time.Second
			answer = &wire.Error{Code: response.Code, RetryAfter: uint32(seconds)}
		default:
			reset(stream)
			return err
		}
	}
	if t := TypeOf(answer); t != TypeError && !requestAnswerType(t) {
		reset(stream)
		return ErrUnsupported
	}
	// A peer that stops reading must not hold this exchange, its answer and
	// one of its 64 places for longer than a request may take (review F4).
	if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > requestTimeout {
		_ = stream.SetWriteDeadline(time.Now().Add(requestTimeout))
	}
	if err := sendAndClose(stream, answer, false); err != nil {
		reset(stream)
		return err
	}
	finishRead(stream)
	return nil
}

// readFrame reads one frame within the connection's body budget. It never
// waits for room (review T10): see connBodyBudget.
func (s *Session) readFrame(stream *transport.Stream) (Frame, error) {
	if s.bodies == nil {
		return ReadFrame(stream)
	}
	return readFrame(stream, s.bodies, func() { stream.CancelRead(0) })
}

// OpenFile starts a file exchange after Hello and leaves both halves open.
// The caller owns the returned stream.
func (s *Session) OpenFile(ctx context.Context, request *wire.FileRequest) (*transport.Stream, error) {
	return s.openLongStream(ctx, request)
}

// OpenOffer reverses the initiator of an exchange for a disconnected waiter.
func (s *Session) OpenOffer(ctx context.Context, request *wire.SlotOffer) (*transport.Stream, error) {
	return s.openLongStream(ctx, request)
}

func (s *Session) openLongStream(ctx context.Context, request proto.Message) (*transport.Stream, error) {
	stream, err := s.conn.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	stop := setStreamDeadline(ctx, stream, time.Time{})
	defer stop()
	if err := WriteFrame(stream, request, true); err != nil {
		reset(stream)
		return nil, err
	}
	return stream, nil
}

// Stream-specific messages followed by raw data use their own layouts.
// A responder may still return UNSUPPORTED for them here.
func requestAnswerType(t Type) bool {
	switch t {
	case 0, TypeHello, TypeError, TypeBlock, TypeHopStream, TypeHopConnect, TypeHopJoin, TypeHopOk:
		return false
	default:
		return true
	}
}

func (s *Session) recordReadError(err error) bool {
	if errors.Is(err, ErrHeader) {
		_ = s.conn.Close(transport.CodeProtocol, "")
		return true
	}
	if !errors.Is(err, ErrMalformed) {
		return false
	}
	s.mu.Lock()
	now := time.Now()
	previous := s.malformed[s.next]
	s.malformed[s.next] = now
	s.next = (s.next + 1) % len(s.malformed)
	s.mu.Unlock()
	if now.Sub(previous) < time.Minute {
		_ = s.conn.Close(transport.CodeProtocol, "")
		return true
	}
	return false
}

func setStreamDeadline(ctx context.Context, stream *transport.Stream, readBy time.Time) func() {
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetWriteDeadline(deadline)
		if readBy.IsZero() || deadline.Before(readBy) {
			readBy = deadline
		}
	}
	if !readBy.IsZero() {
		_ = stream.SetReadDeadline(readBy)
	}
	stop := context.AfterFunc(ctx, func() { _ = stream.SetDeadline(time.Now()) })
	return func() { stop() }
}

func sendAndClose(stream *transport.Stream, message proto.Message, compress bool) error {
	if err := WriteFrame(stream, message, compress); err != nil {
		return err
	}
	return stream.Close()
}

func reset(stream *transport.Stream) {
	stream.CancelRead(0)
	stream.CancelWrite(0)
}

func finishRead(stream *transport.Stream) {
	var trailing [1]byte
	// A FIN can arrive after the frame. Give the peer a chance to half-close
	// before sending STOP_SENDING, which could otherwise cancel its Close.
	if _, err := stream.Read(trailing[:]); err != io.EOF {
		stream.CancelRead(0)
	}
}
