package kad

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// fakeAnswerer serves one KadRequest with a fixed answer and returns a
// Connect that hands out the dialled session and the answerer's contact.
func fakeAnswerer(t *testing.T, answer func(self Contact) *wire.KadAnswer) (Connect, Contact) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	server, key := testTransport(t)
	client, _ := testTransport(t)
	listener, err := protocol.Listen(server, &wire.Hello{Caps: 1, Nat: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	addr := listener.Addr().(*net.UDPAddr).AddrPort()
	self := Contact{key.NodeID(), netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())}
	go func() {
		incoming, err := listener.Accept(ctx)
		if err != nil {
			return
		}
		incoming.ServeOne(ctx, func(context.Context, protocol.Frame) (proto.Message, error) { return answer(self), nil })
	}()
	connect := func(ctx context.Context, c Contact) (*protocol.Session, func(), error) {
		s, err := protocol.Dial(ctx, client, net.UDPAddrFromAddrPort(c.Endpoint), c.ID, nil)
		return s, nil, err
	}
	return connect, self
}

// Review K10: contacts after a family's 16th and names past the last source
// are dropped; the answer is used, and only the extra contacts count one
// failed attempt for the answerer.
func TestAnswerExtrasDropped(t *testing.T) {
	var target ID
	connect, self := fakeAnswerer(t, func(self Contact) *wire.KadAnswer {
		a := &wire.KadAnswer{}
		for i := range 17 {
			c := Contact{target, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 1, byte(i + 1)}), 4000)}
			c.ID[15] = byte(i + 1)
			a.Nodes4 = appendContact(a.Nodes4, c)
		}
		return a
	})
	target = self.ID
	target[0] ^= 0x80
	n := NewNode(Config{ID: ID{0xee}, Named: true})
	answer, router, contacts := n.query(t.Context(), &wire.KadRequest{Target: target[:], Want: 1}, self, connect)
	if answer == nil || !router || len(contacts) != 16 {
		t.Fatalf("answer %v router %v contacts %d", answer, router, len(contacts))
	}
	table := n.Table(false)
	table.mu.Lock()
	defer table.mu.Unlock()
	if i := table.find(self.ID); i < 0 || table.entries[i].failed.IsZero() {
		t.Fatal("extra contacts did not count a failed attempt")
	}
}

func TestAnswerExtraNamesIgnored(t *testing.T) {
	n := NewNode(Config{Named: true})
	source := &wire.Peer{Id: make([]byte, 16), Ep4: endpoint.Append(nil, netip.MustParseAddrPort("127.0.0.1:5"))}
	reply := &wire.KadAnswer{Responsible: true, Sources: []*wire.Peer{source}, FileNames: []string{"a", "b"}}
	if err := n.checkResults(&wire.KadRequest{Target: make([]byte, 16), Kind: wire.Kind_SOURCE, Search: &wire.Query{}}, reply, signedEncodings{}); err != nil || len(reply.FileNames) != 1 {
		t.Fatal(err, reply.FileNames)
	}
}
