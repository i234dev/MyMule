package kad

import (
	"context"
	"crypto/rand"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// scriptedRouter is a ROUTER (Hello ROUTER, nat = 1) whose KadAnswer comes
// from answer; answer may block until ctx ends.
func scriptedRouter(t *testing.T, ctx context.Context, answer func(context.Context, *wire.KadRequest) (proto.Message, error)) Contact {
	t.Helper()
	tr, key := testTransport(t)
	listener, err := protocol.Listen(tr, &wire.Hello{Caps: 1, Nat: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			s, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			go s.Serve(ctx, func(ctx context.Context, f protocol.Frame) (proto.Message, error) {
				r := new(wire.KadRequest)
				if err := f.Decode(r); err != nil {
					return nil, err
				}
				return answer(ctx, r)
			}, nil)
		}
	}()
	ep, _ := endpoint.UDP(listener.Addr())
	return Contact{ID: key.NodeID(), Endpoint: ep}
}

// Review router 8: a walk ending on its deadline while queries are out
// still hands back its candidates in distance order, so the further nodes
// of §10.4 Declined stores are asked closest first.
func TestLookupEndsSorted(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client, _ := testTransport(t)
	connect := func(ctx context.Context, c Contact) (*protocol.Session, func(), error) {
		s, err := protocol.Dial(ctx, client, net.UDPAddrFromAddrPort(c.Endpoint), c.ID, nil)
		return s, func() {}, err
	}
	// Six scripted routers; roles follow their distance to the target.
	var answers [6]func(context.Context, *wire.KadRequest) (proto.Message, error)
	var routers []Contact
	for i := range answers {
		routers = append(routers, scriptedRouter(t, ctx, func(ctx context.Context, r *wire.KadRequest) (proto.Message, error) {
			return answers[i](ctx, r)
		}))
	}
	target := ID{0x55}
	pos := func(c Contact) ID { return RoutingID(c.ID, c.Endpoint.Addr(), true) }
	order := slices.Clone(routers)
	slices.SortFunc(order, func(a, b Contact) int {
		if closer(pos(a), pos(b), target) {
			return -1
		}
		return 1
	})
	index := func(c Contact) int { return slices.Index(routers, c) }
	near, past := pos(order[3]), pos(order[4])
	// Two contacts between the 4th and the 5th router, sent farther first.
	var between []Contact
	for len(between) < 2 {
		var id ID
		rand.Read(id[:])
		c := Contact{ID: id, Endpoint: netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(40000+len(between)))}
		if closer(near, pos(c), target) && closer(pos(c), past, target) {
			between = append(between, c)
		}
	}
	if closer(pos(between[0]), pos(between[1]), target) {
		between[0], between[1] = between[1], between[0]
	}
	var nodes []byte
	for _, c := range between {
		nodes = appendContact(nodes, c)
	}
	plain := func(context.Context, *wire.KadRequest) (proto.Message, error) {
		return &wire.KadAnswer{Responsible: true}, nil
	}
	for i := range 4 {
		answers[index(order[i])] = plain
	}
	answers[index(order[4])] = func(context.Context, *wire.KadRequest) (proto.Message, error) {
		return &wire.KadAnswer{Responsible: true, Nodes4: nodes}, nil
	}
	answers[index(order[5])] = func(ctx context.Context, _ *wire.KadRequest) (proto.Message, error) {
		<-ctx.Done() // never answers within the walk
		return nil, ctx.Err()
	}
	n := NewNode(Config{ID: ID{0xff, 1}, Named: true})
	walk, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	set, _ := n.LookupSet(walk, &wire.KadRequest{Target: target[:]}, false, routers, connect)
	if len(set.Closest) != 4 || len(set.Further) != 1 || set.Further[0].Contact != order[4] {
		t.Fatalf("closest %d, further %v", len(set.Closest), set.Further)
	}
	if len(set.Unqueried) < 2 || set.Unqueried[0] != between[1] || set.Unqueried[1] != between[0] {
		t.Fatalf("unqueried %v, want %v closest first", set.Unqueried, between)
	}
}
