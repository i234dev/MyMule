package protocol

import (
	"context"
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
	conn *transport.Conn
	peer *wire.Hello

	mu        sync.Mutex
	malformed [8]time.Time
	next      int
}

// Dial authenticates the expected peer and exchanges Hello before returning.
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

// PeerHello returns a copy of the peer's Hello. A present advertised endpoint
// in the connection's family uses the observed peer IP and its advertised port.
func (s *Session) PeerHello() *wire.Hello { return proto.CloneOf(s.peer) }

// PeerNodeID returns the identity proven by the transport handshake.
func (s *Session) PeerNodeID() [identity.NodeIDSize]byte { return s.conn.PeerNodeID() }

// RemoteAddr returns the peer's transport address.
func (s *Session) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

// Context is done when the underlying connection closes.
func (s *Session) Context() context.Context { return s.conn.Context() }

// Close ends the connection with CLOSED.
func (s *Session) Close() error { return s.conn.Close(transport.CodeClosed, "") }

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
	if !requestAnswerType(TypeOf(request)) || !requestAnswerType(TypeOf(answer)) {
		return ErrUnsupported
	}
	stream, err := s.conn.OpenStream(ctx)
	if err != nil {
		return err
	}
	stop := setStreamDeadline(ctx, stream, time.Time{})
	defer stop()
	if err := sendAndClose(stream, request, allowCompression); err != nil {
		reset(stream)
		return err
	}
	frame, err := ReadFrame(stream)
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
			err = frame.Decode(answer)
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

const requestTimeout = 30 * time.Second

// ServeOne accepts and handles one request/answer exchange. It discards bytes
// following the request. Handlers should observe ctx during their work.
func (s *Session) ServeOne(ctx context.Context, handler Handler) error {
	stream, err := s.conn.AcceptStream(ctx)
	if err != nil {
		return err
	}
	stop := setStreamDeadline(ctx, stream, stream.OpenedAt().Add(requestTimeout))
	defer stop()
	frame, err := ReadFrame(stream)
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
	if err := sendAndClose(stream, answer, false); err != nil {
		reset(stream)
		return err
	}
	finishRead(stream)
	return nil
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
