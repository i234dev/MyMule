package protocol

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/identity"
	wire "mymule/ed3k/proto"
	quic "mymule/ed3k/third_party/gen/quic"
	"mymule/ed3k/transport"
)

// testTransport joins a named network, where loopback endpoints are
// acceptable (§8.2 (8)).
func testTransport(t *testing.T) (*transport.Transport, *identity.NodeKey) {
	t.Helper()
	return testTransportIn(t, "protocol-tests")
}

func testTransportIn(t *testing.T, network string) (*transport.Transport, *identity.NodeKey) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	tr, err := transport.NewTransport(pc, key, transport.Config{NetworkName: network})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr, key
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func testListener(t *testing.T, tr *transport.Transport) *Listener {
	t.Helper()
	srv, err := Listen(tr, &wire.Hello{Agent: "server"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func dialRaw(t *testing.T, ctx context.Context, tr *transport.Transport, addr net.Addr, key *identity.NodeKey) *transport.Conn {
	t.Helper()
	conn, err := tr.Dial(ctx, addr.(*net.UDPAddr), key.NodeID())
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func openTestStream(t *testing.T, ctx context.Context, conn *transport.Conn) *transport.Stream {
	t.Helper()
	stream, err := conn.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	_ = stream.SetDeadline(deadline)
	return stream
}

func readTestFrame(t *testing.T, stream *transport.Stream) Frame {
	t.Helper()
	f, err := ReadFrame(stream)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func rawHello(t *testing.T, ctx context.Context, conn *transport.Conn) {
	t.Helper()
	stream := openTestStream(t, ctx, conn)
	if stream.StreamID() != 0 {
		t.Fatal("expected stream 0")
	}
	if err := sendAndClose(stream, &wire.Hello{}, false); err != nil {
		t.Fatal(err)
	}
	f := readTestFrame(t, stream)
	if f.Type != TypeHello {
		t.Fatalf("received %d in response to Hello", f.Type)
	}
	finishRead(stream)
}

func requireCloseCode(t *testing.T, ctx context.Context, conn *transport.Conn, code transport.CloseCode) {
	t.Helper()
	select {
	case <-conn.Context().Done():
		var closeErr *quic.ApplicationError
		err := context.Cause(conn.Context())
		if !errors.As(err, &closeErr) || closeErr.ErrorCode != code {
			t.Fatalf("connection closed with %v, want code %d", err, code)
		}
	case <-ctx.Done():
		t.Fatal("connection did not close")
	}
}

func TestSessionHelloAndRequest(t *testing.T) {
	ctx := testContext(t)
	server, serverKey := testTransport(t)
	client, clientKey := testTransport(t)
	listener := testListener(t, server)
	clientSession, err := Dial(ctx, client, listener.Addr().(*net.UDPAddr), serverKey.NodeID(),
		&wire.Hello{Agent: "test client", Ep4: []byte{192, 0, 1, 7, 0x80, 0x01}, Caps: 1<<6 | 1<<62, Nat: 9, Dict: 5})
	if err != nil {
		t.Fatal(err)
	}
	serverSession, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	peer := serverSession.PeerHello()
	if peer.Agent != "test client" || peer.Caps != 1<<6 || peer.Nat != 0 || peer.Dict != 0 ||
		!bytes.Equal(peer.Ep4, []byte{127, 0, 0, 1, 0x80, 0x01}) || len(peer.Ep6) != 0 {
		t.Fatalf("client Hello: %v", peer)
	}
	peer.Ep4[0] = 0
	if serverSession.PeerHello().Ep4[0] != 127 || serverSession.PeerNodeID() != clientKey.NodeID() {
		t.Fatal("client Hello alias or wrong TLS identity")
	}
	peer = clientSession.PeerHello()
	if peer.Agent != "server" || len(peer.Observed) != 6 || len(peer.Ep4) != 0 {
		t.Fatalf("server Hello: %v", peer)
	}

	served := make(chan error, 1)
	go func() {
		served <- serverSession.ServeOne(ctx, func(_ context.Context, request Frame) (proto.Message, error) {
			msg := new(wire.Chat)
			if err := request.Decode(msg); err != nil {
				return nil, err
			}
			if !request.compressed || msg.Text != strings.Repeat("test ", 32) {
				return nil, ErrMalformed
			}
			return &wire.ChatAck{}, nil
		})
	}()
	if err := clientSession.Request(ctx, &wire.Chat{Text: strings.Repeat("test ", 32)}, &wire.ChatAck{}, true); err != nil {
		t.Fatal(err)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}

	// The same connection remains usable after a remote Error.
	go func() { served <- serverSession.ServeOne(ctx, nil) }()
	err = clientSession.Request(ctx, &wire.Chat{}, &wire.ChatAck{}, false)
	var remote *RemoteError
	if !errors.As(err, &remote) || remote.Code != wire.Error_UNSUPPORTED || remote.RetryDelay(0) != time.Minute {
		t.Fatalf("wanted UNSUPPORTED, got %v", err)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}

	// Either side may initiate an exchange after Hello.
	go func() {
		served <- clientSession.ServeOne(ctx, func(_ context.Context, _ Frame) (proto.Message, error) {
			return &wire.Error{Code: 87, RetryAfter: 999999}, nil
		})
	}()
	err = serverSession.Request(ctx, &wire.Chat{}, &wire.ChatAck{}, false)
	if !errors.As(err, &remote) || remote.Code != wire.Error_UNKNOWN || remote.RetryDelay(time.Minute) != 24*time.Hour {
		t.Fatalf("unrecognized remote error: %v", err)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

func TestHelloGateWhileAnotherPeerConnects(t *testing.T) {
	ctx := testContext(t)
	server, key := testTransport(t)
	l := testListener(t, server)
	client, _ := testTransport(t)
	waiting := dialRaw(t, ctx, client, l.Addr(), key)
	helloStream := openTestStream(t, ctx, waiting)
	early := openTestStream(t, ctx, waiting)
	// Send on stream 4 first, so stream 0 exists at the transport before
	// any Hello bytes arrive.
	if err := sendAndClose(early, &wire.Chat{}, false); err != nil {
		t.Fatal(err)
	}
	_ = early.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := ReadFrame(early); err == nil {
		t.Fatal("answered another stream before reading Hello")
	} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatalf("stream closed before Hello: %v", err)
	}
	deadline, _ := ctx.Deadline()
	_ = early.SetReadDeadline(deadline)

	otherClient, otherKey := testTransport(t)
	if _, err := Dial(ctx, otherClient, l.Addr().(*net.UDPAddr), key.NodeID(), nil); err != nil {
		t.Fatal(err)
	}
	other, err := l.Accept(ctx)
	if err != nil || other.PeerNodeID() != otherKey.NodeID() {
		t.Fatalf("stalled Hello prevented another peer connecting: %v", err)
	}
	if err := WriteFrame(helloStream, &wire.Hello{}, false); err != nil {
		t.Fatal(err)
	}
	if frame := readTestFrame(t, helloStream); frame.Type != TypeHello {
		t.Fatalf("answer type %d", frame.Type)
	}
	session, err := l.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-helloStream.Context().Done():
		t.Fatal("responder stopped the Hello stream before the initiator could half-close")
	case <-time.After(50 * time.Millisecond):
	}
	if err := helloStream.Close(); err != nil {
		t.Fatal(err)
	}
	if err := session.ServeOne(ctx, nil); err != nil {
		t.Fatal(err)
	}
	var remote *RemoteError
	err = decodeRemoteError(readTestFrame(t, early))
	if !errors.As(err, &remote) || remote.Code != wire.Error_UNSUPPORTED {
		t.Fatalf("wanted UNSUPPORTED on early exchange after Hello, got %v", err)
	}
}

func TestMalformedHelloDeliversErrorBeforeClose(t *testing.T) {
	ctx := testContext(t)
	server, key := testTransport(t)
	l := testListener(t, server)
	client, _ := testTransport(t)
	conn := dialRaw(t, ctx, client, l.Addr(), key)
	stream := openTestStream(t, ctx, conn)
	if err := sendAndClose(stream, &wire.Hello{Nick: strings.Repeat("é", 33)}, true); err != nil {
		t.Fatal(err)
	}
	var failure *RemoteError
	if err := decodeRemoteError(readTestFrame(t, stream)); !errors.As(err, &failure) || failure.Code != wire.Error_MALFORMED {
		t.Fatalf("wanted MALFORMED before close, got %v", err)
	}
	requireCloseCode(t, ctx, conn, transport.CodeProtocol)
}

func TestSessionMalformedLimit(t *testing.T) {
	ctx := testContext(t)
	server, key := testTransport(t)
	l := testListener(t, server)
	client, _ := testTransport(t)
	conn := dialRaw(t, ctx, client, l.Addr(), key)
	rawHello(t, ctx, conn)
	session, err := l.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 9; i++ {
		stream := openTestStream(t, ctx, conn)
		if err := sendAndClose(stream, &wire.Hello{}, false); err != nil {
			t.Fatal(err)
		}
		err := session.ServeOne(ctx, nil)
		if i == 8 {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("ninth malformed frame: %v", err)
			}
			break
		}
		if err != nil {
			t.Fatalf("malformed frame %d: %v", i+1, err)
		}
		failure := new(wire.Error)
		if err := readTestFrame(t, stream).Decode(failure); err != nil || failure.Code != wire.Error_MALFORMED {
			t.Fatalf("malformed frame %d: %v (%v)", i+1, failure, err)
		}
		finishRead(stream)
	}
	requireCloseCode(t, ctx, conn, transport.CodeProtocol)
}

func TestSessionCloseOnBadHeader(t *testing.T) {
	ctx := testContext(t)
	server, key := testTransport(t)
	l := testListener(t, server)
	client, _ := testTransport(t)
	conn := dialRaw(t, ctx, client, l.Addr(), key)
	rawHello(t, ctx, conn)
	session, err := l.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stream := openTestStream(t, ctx, conn)
	if _, err := stream.Write([]byte{6, 0x81, 0x80, 0x40}); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if err := session.ServeOne(ctx, nil); !errors.Is(err, ErrHeader) {
		t.Fatalf("oversized header: %v", err)
	}
	requireCloseCode(t, ctx, conn, transport.CodeProtocol)
}

func TestSessionDoesNotAnswerError(t *testing.T) {
	ctx := testContext(t)
	server, key := testTransport(t)
	l := testListener(t, server)
	client, _ := testTransport(t)
	conn := dialRaw(t, ctx, client, l.Addr(), key)
	rawHello(t, ctx, conn)
	session, err := l.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stream := openTestStream(t, ctx, conn)
	if err := sendAndClose(stream, &wire.Error{Code: wire.Error_UNSUPPORTED}, false); err != nil {
		t.Fatal(err)
	}
	if err := session.ServeOne(ctx, nil); err != nil {
		t.Fatal(err)
	}
	f, err := ReadFrame(stream)
	var resetErr *quic.StreamError
	if !errors.As(err, &resetErr) || resetErr.ErrorCode != 0 {
		t.Fatalf("unexpected answer type %d or status %v", f.Type, err)
	}
	if conn.Context().Err() != nil {
		t.Fatal("single failed exchange closed the connection")
	}
}

func TestDialRejectsNonHelloAnswer(t *testing.T) {
	ctx := testContext(t)
	server, key := testTransport(t)
	raw, err := server.Listen()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	client, _ := testTransport(t)
	dialed := make(chan error, 1)
	go func() {
		_, err := Dial(ctx, client, raw.Addr().(*net.UDPAddr), key.NodeID(), nil)
		dialed <- err
	}()

	conn, err := raw.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	_ = stream.SetDeadline(deadline)
	if frame := readTestFrame(t, stream); frame.Type != TypeHello {
		t.Fatalf("initiator sent type %d on stream 0", frame.Type)
	}
	if err := sendAndClose(stream, &wire.Error{Code: wire.Error_UNSUPPORTED}, false); err != nil {
		t.Fatal(err)
	}
	if err := <-dialed; !errors.Is(err, ErrMalformed) {
		t.Fatalf("expected Hello rejection, got %v", err)
	}
	requireCloseCode(t, ctx, conn, transport.CodeProtocol)
}

// Review T11 and K19: PeerSession finds the session on the kept connection in
// either direction, and a session that lost to a duplicate (§4.6) names the
// kept one through Kept.
func TestPeerSessionAndKept(t *testing.T) {
	ctx := testContext(t)
	newKeyed := func(key *identity.NodeKey) *transport.Transport {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		tr, err := transport.NewTransport(pc, key, transport.Config{NetworkName: "protocol-tests"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tr.Close() })
		return tr
	}
	lowerKey, _ := identity.GenerateNodeKey()
	higherKey, _ := identity.GenerateNodeKey()
	lowerID, higherID := lowerKey.NodeID(), higherKey.NodeID()
	if bytes.Compare(lowerID[:], higherID[:]) > 0 {
		lowerKey, higherKey, lowerID, higherID = higherKey, lowerKey, higherID, lowerID
	}
	higher := newKeyed(higherKey)
	l := testListener(t, higher)
	accepted := make(chan *Session, 2)
	go func() {
		for {
			s, err := l.Accept(ctx)
			if err != nil {
				return
			}
			accepted <- s
		}
	}()
	lower := newKeyed(lowerKey)
	lowerLn := testListener(t, lower)
	old, err := Dial(ctx, higher, lowerLn.Addr().(*net.UDPAddr), lowerID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if PeerSession(higher, lowerID, true) != old {
		t.Fatal("PeerSession misses the outbound session")
	}
	if _, err := old.Kept(ctx); !errors.Is(err, ErrNotSuperseded) {
		t.Fatalf("Kept before losing: %v", err)
	}
	// The lower node restarts and dials: the tie rule keeps its connection.
	restarted := newKeyed(lowerKey)
	fresh, err := Dial(ctx, restarted, l.Addr().(*net.UDPAddr), higherID, nil)
	if err != nil {
		t.Fatal(err)
	}
	inbound := <-accepted
	kept, err := old.Kept(ctx)
	if err != nil || kept != inbound {
		t.Fatalf("Kept: %v", err)
	}
	if old.Current() || !inbound.Current() {
		t.Fatal("Current")
	}
	if PeerSession(higher, lowerID, true) != inbound || PeerSession(higher, lowerID, false) != nil {
		t.Fatal("PeerSession misses the inbound session")
	}
	select {
	case <-old.Superseded():
	default:
		t.Fatal("Superseded not closed")
	}
	_ = fresh
}
