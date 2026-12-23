package node

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

// §9.4 Listing: a relay with every slot taken, ours among them, clears
// RELAY. Verified with nat = 1 on a connection of this node, it is listed
// all the same; without a reservation there it is not asked.
func TestFullRelayHoldingOurSlotListed(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	tr, err := transport.NewTransport(pc, key, transport.Config{NetworkName: "runtime-test"})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	listener, err := protocol.Listen(tr, &wire.Hello{Caps: 1, Nat: 1})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			s, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			go s.Serve(ctx, func(context.Context, protocol.Frame) (proto.Message, error) {
				return &wire.Relay{Ttl: 60}, nil
			}, nil)
		}
	}()
	ep, err := endpoint.UDP(pc.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	relay := kad.Contact{ID: key.NodeID(), Endpoint: ep}
	leaf, _ := testNode(t, false)
	if err := leaf.ReserveRelay(ctx, relay); !errors.Is(err, protocol.ErrUnsupported) {
		t.Fatal("asked a node without RELAY:", err)
	}
	s, err := leaf.Connect(ctx, relay)
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.relays.Move(ctx, s); err != nil { // the slot, held from before
		t.Fatal(err)
	}
	if err := leaf.ReserveRelay(ctx, relay); err != nil {
		t.Fatal(err)
	}
	if r4, _ := listRelays(leaf.heldRelays(), true, false); len(r4) != 1 || r4[0] != relay {
		t.Fatal("relay holding our slot not listed:", r4)
	}
}
