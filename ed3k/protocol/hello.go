package protocol

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	wire "mymule/ed3k/proto"
	"mymule/ed3k/transport"
)

const (
	helloTimeout = 30 * time.Second
	knownCaps    = (1<<25 - 1) &^ (1<<5 | 1<<7 | 1<<8)
)

// prepareHello owns a copy of the user's configuration and clears fields
// supplied by this binding or reserved in version 1.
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
	return out, nil
}

func normalizeHello(hello *wire.Hello) error {
	if len(hello.Agent) > 64 || len(hello.Nick) > 64 || !utf8.ValidString(hello.Agent) || !utf8.ValidString(hello.Nick) {
		return ErrMalformed
	}
	if !validEndpoint(hello.Observed, 0) || !validEndpoint(hello.Ep4, 6) || !validEndpoint(hello.Ep6, 18) {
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

// A zero size accepts either family. An absent endpoint is valid in both.
func validEndpoint(body []byte, size int) bool {
	if len(body) == 0 {
		return true
	}
	if size != 0 && len(body) != size || len(body) != 6 && len(body) != 18 {
		return false
	}
	addr, _ := netip.AddrFromSlice(body[:len(body)-2])
	return !addr.Is4In6() && !(addr.Is6() && addr.IsLinkLocalUnicast()) &&
		binary.BigEndian.Uint16(body[len(body)-2:]) != 0
}

func observedEndpoint(conn *transport.Conn) ([]byte, error) {
	remote, ok := conn.RemoteAddr().(*net.UDPAddr)
	if !ok {
		return nil, errors.New("ed3k: expected a UDP peer address")
	}
	addr, ok := netip.AddrFromSlice(remote.IP)
	if !ok || remote.Port <= 0 || remote.Port > 65535 {
		return nil, errors.New("ed3k: invalid UDP peer address")
	}
	return binary.BigEndian.AppendUint16(addr.Unmap().AsSlice(), uint16(remote.Port)), nil
}

func readHello(frame Frame, observed []byte) (*wire.Hello, error) {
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
	sameFamily := hello.Ep6
	if len(observed) == 6 {
		sameFamily = hello.Ep4
	}
	if len(sameFamily) != 0 {
		if !validEndpoint(observed, 0) {
			// A link-local IPv6 address has no interface scope on the wire.
			hello.Ep6 = nil
		} else {
			copy(sameFamily, observed[:len(observed)-2])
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
		_ = conn.Close(code, "")
	}()

	observed, err := observedEndpoint(conn)
	if err != nil {
		return nil, err
	}
	local := proto.CloneOf(template)
	if validEndpoint(observed, 0) {
		local.Observed = observed
	}
	var stream *transport.Stream
	if initiator {
		stream, err = conn.OpenStream(ctx)
	} else {
		stream, err = conn.AcceptStream(ctx)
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

	frame, err := ReadFrame(stream)
	var peer *wire.Hello
	if err == nil {
		peer, err = readHello(frame, observed)
	}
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
	return &Session{conn: conn, peer: peer}, nil
}
