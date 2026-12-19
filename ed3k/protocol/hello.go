package protocol

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/transport"
)

const (
	helloTimeout = 30 * time.Second
	knownCaps    = (1<<25 - 1) &^ (1<<5 | 1<<7 | 1<<8)
)

// ValidateHello checks a local Hello template without opening a connection.
func ValidateHello(hello *wire.Hello) error {
	_, err := prepareHello(hello)
	return err
}

// prepareHello owns a copy of the user's configuration and clears fields
// supplied by this binding or reserved in version 1. A local endpoint that
// could not be dialled at all (port 0, IPv4-mapped, link-local) is an error.
func prepareHello(hello *wire.Hello) (*wire.Hello, error) {
	out := new(wire.Hello)
	if hello != nil {
		out.Caps, out.Agent, out.Nick, out.Nat = hello.Caps, hello.Agent, hello.Nick, hello.Nat
		out.Ep4 = append([]byte(nil), hello.Ep4...)
		out.Ep6 = append([]byte(nil), hello.Ep6...)
	}
	if err := normalizeHello(out); err != nil {
		return nil, err
	}
	for _, ep := range [][]byte{out.Ep4, out.Ep6} {
		if _, err := endpoint.Parse(ep); len(ep) != 0 && err != nil {
			return nil, ErrMalformed
		}
	}
	return out, nil
}

// normalizeHello applies the rules that make a Hello malformed and reads
// out-of-range values as §5.5 says.
func normalizeHello(hello *wire.Hello) error {
	if len(hello.Agent) > 64 || len(hello.Nick) > 64 || !utf8.ValidString(hello.Agent) || !utf8.ValidString(hello.Nick) {
		return ErrMalformed
	}
	// Only a wrong length makes an endpoint field malformed (§0, §5.5).
	if !endpointSize(hello.Observed, 6, 18) || !endpointSize(hello.Ep4, 6, 6) || !endpointSize(hello.Ep6, 18, 18) {
		return ErrMalformed
	}
	if hello.Nat > 3 {
		hello.Nat = 0
	}
	hello.Caps &= knownCaps
	hello.Puzzle = nil
	hello.ProtoReflect().SetUnknown(nil)
	return nil
}

func endpointSize(body []byte, a, b int) bool {
	return len(body) == 0 || len(body) == a || len(body) == b
}

// acceptable reports whether a wire endpoint may be used in this network:
// an address §8.2 (7) accepts, or (8) in a named network, never port 0, an
// IPv4-mapped IPv6 address or fe80::/10 (§5.5, §8.2).
func acceptable(body []byte, named bool) bool {
	ep, err := endpoint.Parse(body)
	return err == nil && endpoint.Allowed(ep, named)
}

func observedEndpoint(conn *transport.Conn) ([]byte, error) {
	ep, err := endpoint.UDP(conn.RemoteAddr())
	if err != nil {
		return nil, err
	}
	return endpoint.Append(nil, ep), nil
}

// readHello decodes the peer's Hello. observed is the peer's endpoint as
// this node sees it, so its length is the connection's family. An endpoint
// field of the right length that is not acceptable as sent, and an observed
// of the other family, read as absent; the Hello stands (§5.5, review F3/F11).
func readHello(frame Frame, observed []byte, named bool) (*wire.Hello, error) {
	if frame.Type != TypeHello {
		return nil, ErrMalformed
	}
	hello := new(wire.Hello)
	if err := frame.Decode(hello); err != nil {
		return nil, err
	}
	if err := normalizeHello(hello); err != nil {
		return nil, err
	}
	if len(hello.Observed) != len(observed) || !acceptable(hello.Observed, named) {
		hello.Observed = nil
	}
	// Acceptability is checked first, on address and port as sent: one read
	// as absent stays absent (§5.5, spec 68fb333). Then, in the connection's
	// family, the address is the observed one, whatever Hello says; an
	// observed address this network cannot use leaves nothing to advertise.
	sameFamily, otherFamily := &hello.Ep6, &hello.Ep4
	if len(observed) == 6 {
		sameFamily, otherFamily = &hello.Ep4, &hello.Ep6
	}
	for _, ep := range []*[]byte{sameFamily, otherFamily} {
		if !acceptable(*ep, named) {
			*ep = nil
		}
	}
	if len(*sameFamily) != 0 {
		copy(*sameFamily, observed[:len(observed)-2])
		if !acceptable(*sameFamily, named) {
			*sameFamily = nil
		}
	}
	return hello, nil
}

func exchangeHello(ctx context.Context, conn *transport.Conn, template *wire.Hello, initiator bool) (_ *Session, err error) {
	deadline := conn.HandshakeTime().Add(helloTimeout)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	helloReceived := conn.ExpectHello()
	defer func() {
		if err == nil {
			return
		}
		code := transport.CodeProtocol
		if cause := context.Cause(ctx); cause != nil && time.Now().Before(deadline) {
			code = transport.CodeClosed // The caller stopped waiting.
		}
		if errors.Is(err, transport.ErrConnectionDraining) {
			code = transport.CodeClosed // Local duplicate resolution, not the peer's fault (review W1).
		}
		_ = conn.Close(code, "")
	}()

	observed, err := observedEndpoint(conn)
	if err != nil {
		return nil, err
	}
	local := proto.CloneOf(template)
	if acceptable(observed, conn.NamedNetwork()) {
		local.Observed = observed
	}
	// Hello is connection setup: it goes through also on a connection that
	// already lost a simultaneous dial (§4.6, review W1). Exchanges after it
	// follow the duplicate rule.
	var stream *transport.Stream
	if initiator {
		stream, err = conn.OpenHelloStream(ctx)
	} else {
		stream, err = conn.AcceptHelloStream(ctx)
	}
	if err != nil {
		return nil, err
	}
	if stream.StreamID() != 0 {
		return nil, fmt.Errorf("ed3k: expected Hello on stream 0, got %d", stream.StreamID())
	}
	stop := setStreamDeadline(ctx, stream, time.Time{})
	defer stop()
	if initiator {
		if err := sendAndClose(stream, local, true); err != nil {
			return nil, err
		}
	}

	// Stream 0 is read within the same body budget as the exchanges after it.
	bodies := newBodyBudget()
	frame, err := readFrame(stream, bodies, func() { stream.CancelRead(0) })
	var peer *wire.Hello
	if err == nil {
		peer, err = readHello(frame, observed, conn.NamedNetwork())
	}
	frame.release()
	if err != nil {
		if !initiator && frame.Type != TypeError && (errors.Is(err, ErrMalformed) || errors.Is(err, ErrUnsupported)) {
			code := wire.Error_MALFORMED
			if errors.Is(err, ErrUnsupported) {
				code = wire.Error_UNSUPPORTED
			}
			if sendAndClose(stream, &wire.Error{Code: code}, false) == nil {
				_ = stream.WaitSendAcknowledged(ctx)
			}
		}
		return nil, err
	}
	helloReceived()
	if !initiator {
		if err := sendAndClose(stream, local, true); err != nil {
			return nil, err
		}
	}
	// The peer's Hello is already available. Finish the stream independently
	// of the others, using the existing deadline if its FIN is still in flight.
	go finishRead(stream)
	session := &Session{conn: conn, peer: peer, initiated: initiator, bodies: bodies}
	conn.Attach(session) // found by PeerSession and Kept
	return session, nil
}
