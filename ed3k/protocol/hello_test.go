package protocol

import (
	"bytes"
	"errors"
	"testing"

	wire "mymule/ed3k/proto"
	quic "mymule/ed3k/third_party/gen/quic"
	"mymule/ed3k/transport"
)

// helloFrom sends a raw Hello on stream 0 and returns the listener's view.
func helloFrom(t *testing.T, network string, hello *wire.Hello) (*wire.Hello, *wire.Hello) {
	t.Helper()
	ctx := testContext(t)
	server, key := testTransportIn(t, network)
	l, err := Listen(server, &wire.Hello{Agent: "server"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	client, _ := testTransportIn(t, network)
	conn := dialRaw(t, ctx, client, l.Addr(), key)
	stream := openTestStream(t, ctx, conn)
	if err := sendAndClose(stream, hello, false); err != nil {
		t.Fatal(err)
	}
	answer := new(wire.Hello)
	if err := readTestFrame(t, stream).Decode(answer); err != nil {
		t.Fatal(err)
	}
	session, err := l.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return session.PeerHello(), answer
}

var (
	public4   = []byte{192, 0, 1, 7, 0x12, 0x34} // 192.0.1.7 is global unicast
	public6   = append(bytes.Repeat([]byte{0x2a, 0x01}, 8), 0x12, 0x34)
	linkLocal = append([]byte{0xfe, 0x80, 14: 0, 15: 1}, 0x12, 0x34)
	mapped    = []byte{10: 0xff, 11: 0xff, 12: 192, 13: 0, 14: 1, 15: 7, 16: 0x12, 17: 0x34}
)

// Review F3, F11: a right-length endpoint that is not acceptable reads as
// absent instead of making the Hello malformed (spec 4e1f73e §5.5).
func TestHelloUnacceptableEndpointsReadAsAbsent(t *testing.T) {
	for _, test := range []struct {
		name               string
		network            string
		sent               *wire.Hello
		observed, ep4, ep6 bool // still present at the receiver
	}{
		{"observed of the other family", "named", &wire.Hello{Observed: public6, Ep6: public6}, false, false, true},
		{"observed link-local", "named", &wire.Hello{Observed: linkLocal}, false, false, false},
		{"port 0", "named", &wire.Hello{Ep4: []byte{127, 0, 0, 1, 0, 0}, Ep6: append(public6[:16:16], 0, 0)}, false, false, false},
		{"IPv4-mapped ep6", "named", &wire.Hello{Ep4: public4, Ep6: mapped}, false, true, false},
		// Spec 68fb333 §5.5: the check comes first, on the address as sent.
		{"unacceptable address stays absent", "named", &wire.Hello{Ep4: []byte{192, 0, 2, 1, 0x12, 0x34}}, false, false, false},
		{"acceptable address replaced by the observed one", "named", &wire.Hello{Ep4: public4}, false, true, false},
		{"link-local ep6", "named", &wire.Hello{Ep6: linkLocal}, false, false, false},
		{"loopback in the public network", "", &wire.Hello{Observed: []byte{127, 0, 0, 1, 0x12, 0x34}, Ep4: public4}, false, false, false},
		{"loopback in a named network", "named", &wire.Hello{Observed: []byte{127, 0, 0, 1, 0x12, 0x34}, Ep4: public4}, true, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			peer, _ := helloFrom(t, test.network, test.sent)
			if (len(peer.Observed) != 0) != test.observed || (len(peer.Ep4) != 0) != test.ep4 || (len(peer.Ep6) != 0) != test.ep6 {
				t.Fatalf("received observed=%x ep4=%x ep6=%x", peer.Observed, peer.Ep4, peer.Ep6)
			}
			if test.ep4 && !bytes.Equal(peer.Ep4, []byte{127, 0, 0, 1, 0x12, 0x34}) {
				t.Fatalf("ep4 of the connection's family %x", peer.Ep4)
			}
		})
	}
}

func TestHelloEndpointOfWrongLengthIsMalformed(t *testing.T) {
	for _, hello := range []*wire.Hello{{Observed: public4[:5]}, {Ep4: public6}, {Ep6: public4}} {
		ctx := testContext(t)
		server, key := testTransport(t)
		l := testListener(t, server)
		client, _ := testTransport(t)
		conn := dialRaw(t, ctx, client, l.Addr(), key)
		stream := openTestStream(t, ctx, conn)
		if err := sendAndClose(stream, hello, false); err != nil {
			t.Fatal(err)
		}
		// The responder closes with PROTOCOL once the Error is acknowledged
		// (§5.5). Acknowledged is not read: quic-go fails a Read once the
		// close arrives, even over buffered data, so either outcome is valid.
		frame, err := ReadFrame(stream)
		if err == nil {
			failure := new(wire.Error)
			if err := frame.Decode(failure); err != nil || failure.Code != wire.Error_MALFORMED {
				t.Fatalf("Hello %v answered %v (%v)", hello, failure, err)
			}
		} else if closeErr := (*quic.ApplicationError)(nil); !errors.As(err, &closeErr) || closeErr.ErrorCode != transport.CodeProtocol {
			t.Fatalf("Hello %v: reading the answer failed with %v", hello, err)
		}
		requireCloseCode(t, ctx, conn, transport.CodeProtocol)
	}
}

func TestPublicNetworkSendsNoPrivateObserved(t *testing.T) {
	_, answer := helloFrom(t, "", &wire.Hello{})
	if len(answer.Observed) != 0 {
		t.Fatalf("loopback observed %x sent in the public network", answer.Observed)
	}
	_, answer = helloFrom(t, "named", &wire.Hello{})
	if len(answer.Observed) != 6 {
		t.Fatalf("named network observed %x", answer.Observed)
	}
}
