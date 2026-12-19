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

	"mymule/ed3k/identity"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

type peerSide struct {
	tr       *transport.Transport
	key      *identity.NodeKey
	listener *protocol.Listener
	contact  Contact
}

func newPeerSide(t *testing.T, hello *wire.Hello) peerSide {
	t.Helper()
	tr, key := testTransport(t)
	ln, err := protocol.Listen(tr, hello)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	addr := ln.Addr().(*net.UDPAddr).AddrPort()
	return peerSide{tr, key, ln, Contact{key.NodeID(), netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())}}
}

// dialIn makes from open a connection to to, with from's Hello, and returns
// the session as to sees it.
func dialIn(t *testing.T, from, to peerSide, hello *wire.Hello) *protocol.Session {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for {
		_, err := protocol.Dial(ctx, from.tr, net.UDPAddrFromAddrPort(to.contact.Endpoint), to.contact.ID, hello)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond) // a closed connection may still be draining
	}
	s, err := to.listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func dialOut(t *testing.T, from, to peerSide) *protocol.Session {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s, err := protocol.Dial(ctx, from.tr, net.UDPAddrFromAddrPort(to.contact.Endpoint), to.contact.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	go to.listener.Accept(ctx)
	return s
}

func entryOf(table *Table, id ID) (tableEntry, bool) {
	table.mu.Lock()
	defer table.mu.Unlock()
	if i := table.find(id); i >= 0 {
		return table.entries[i], true
	}
	return tableEntry{}, false
}

// Review K2: a node first learned from a connection it opened keeps the
// dialled-in mark when the outbound check inserts it; one first named by an
// answer does not.
func TestDialledInMark(t *testing.T) {
	router := &wire.Hello{Caps: 1, Nat: 1}
	self := newPeerSide(t, router)
	table := NewTable(self.key.NodeID(), false, true)
	now := time.Now()

	in := newPeerSide(t, router)
	inbound := dialIn(t, in, self, router)
	table.ObserveInbound(inbound, now)
	inbound.Close()
	if !table.ObserveOutbound(dialOut(t, self, in), now) {
		t.Fatal("verified contact not inserted")
	}
	if e, ok := entryOf(table, in.contact.ID); !ok || !e.dialedIn {
		t.Fatal("dial-in contact not marked")
	}

	named := newPeerSide(t, router)
	table.Learned([]Contact{named.contact}, now)
	inbound = dialIn(t, named, self, router)
	table.ObserveInbound(inbound, now)
	inbound.Close()
	table.ObserveOutbound(dialOut(t, self, named), now)
	if e, ok := entryOf(table, named.contact.ID); !ok || e.dialedIn {
		t.Fatal("contact learned from an answer marked dialled-in")
	}
}

func TestDialledInShareOfBucket(t *testing.T) {
	table := NewTable(ID{}, false, true)
	for i := range bucketSize {
		id := ID{0x80, byte(i)}
		ep := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, byte(i + 1)}), 1)
		ok := table.insert(tableEntry{contact: Contact{id, ep}, dialedIn: true})
		if ok != (i < bucketSize/2) {
			t.Fatalf("dialled-in %d inserted %v", i, ok)
		}
	}
}

// Review K9: a later inbound Hello without ROUTER removes the contact.
func TestInboundHelloWithoutRouterRemoves(t *testing.T) {
	router := &wire.Hello{Caps: 1, Nat: 1}
	self := newPeerSide(t, router)
	table := NewTable(self.key.NodeID(), false, true)
	peer := newPeerSide(t, router)
	out := dialOut(t, self, peer)
	if !table.ObserveOutbound(out, time.Now()) {
		t.Fatal("not inserted")
	}
	out.Close()
	table.ObserveInbound(dialIn(t, peer, self, &wire.Hello{Caps: 1, Nat: 2}), time.Now())
	if _, ok := entryOf(table, peer.contact.ID); ok {
		t.Fatal("contact kept after Hello without nat = 1")
	}
}

// Review K12 (Kad side of N1): a ROUTER open in the connection's family is
// responsible while it knows fewer than K closer contacts; without ROUTER it
// only returns contacts.
func TestRouterResponsibility(t *testing.T) {
	for _, router := range []bool{false, true} {
		dialed, node := sessionPair(t, Config{Address4: netip.MustParseAddrPort("127.0.0.1:9")}, &wire.Hello{Caps: 1, Nat: 1}, 1)
		node.SetRouter(func(bool) bool { return router })
		target := ID{1}
		answer := new(wire.KadAnswer)
		store := &wire.Store{Source: &wire.Peer{}}
		if err := dialed.Request(t.Context(), &wire.KadRequest{Target: target[:], Kind: wire.Kind_SOURCE, Store: store}, answer, true); err != nil {
			t.Fatal(err)
		}
		if answer.Responsible != router || router && !slices.Equal(answer.Results, []wire.StoreResult{wire.StoreResult_STORED}) {
			t.Fatalf("router %v: %v", router, answer)
		}
	}
}

// Spec 4e1f73e §10.2: the Hello of a check dial saying ROUTER and nat = 1
// verifies the contact even when the KadRequest itself gets an Error.
func TestCheckDialHelloVerifies(t *testing.T) {
	for _, check := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		self := newPeerSide(t, &wire.Hello{Caps: 1, Nat: 1})
		peer := newPeerSide(t, &wire.Hello{Caps: 1, Nat: 1})
		go func() {
			s, err := peer.listener.Accept(ctx)
			if err == nil {
				s.ServeOne(ctx, func(context.Context, protocol.Frame) (proto.Message, error) { return nil, protocol.ErrUnsupported })
			}
		}()
		n := NewNode(Config{ID: self.key.NodeID(), Named: true})
		table := n.Table(false)
		table.insert(tableEntry{contact: peer.contact, failed: time.Now().Add(-time.Minute)})
		connect := func(ctx context.Context, c Contact) (*protocol.Session, func(), error) {
			s, err := protocol.Dial(ctx, self.tr, net.UDPAddrFromAddrPort(c.Endpoint), c.ID, nil)
			return s, nil, err
		}
		n.ask(ctx, &wire.KadRequest{Target: make([]byte, 16), Want: 1}, peer.contact, connect, check)
		e, _ := entryOf(table, peer.contact.ID)
		if e.failed.IsZero() != check {
			t.Fatalf("check %v: failed count %v", check, e.failed)
		}
	}
}

// Review K2: the dialled-in mark outlives 6 h and a flood of node IDs
// learned from answers.
func TestDialledInMarkKept(t *testing.T) {
	router := &wire.Hello{Caps: 1, Nat: 1}
	self := newPeerSide(t, router)
	table := NewTable(self.key.NodeID(), false, true)
	now := time.Now()
	in := newPeerSide(t, router)
	inbound := dialIn(t, in, self, router)
	table.ObserveInbound(inbound, now)
	inbound.Close()
	later := now.Add(7 * time.Hour)
	var flood []Contact
	for i := range maxLearned + 10 {
		flood = append(flood, Contact{ID: ID{0xff, byte(i), byte(i >> 8)}})
	}
	table.Learned(flood, later)
	table.Learned([]Contact{in.contact}, later)
	if !table.ObserveOutbound(dialOut(t, self, in), later) {
		t.Fatal("verified contact not inserted")
	}
	if e, ok := entryOf(table, in.contact.ID); !ok || !e.dialedIn {
		t.Fatal("dial-in mark forgotten")
	}
}

// Review K20: an also target outside the zone of a ROUTER is answered FAR,
// not stored (§10.3 Source records for many targets).
func TestAlsoOutsideZoneFar(t *testing.T) {
	dialed, node := sessionPair(t, Config{Address4: netip.MustParseAddrPort("127.0.0.1:9")}, &wire.Hello{Caps: 1, Nat: 1}, 1)
	node.SetRouter(func(bool) bool { return true })
	own, _ := node.v4.Own()
	far := own
	far[0] ^= 0x80
	for i := 0; node.v4.closerCount(far, own, bucketSize) < bucketSize && i < 1000; i++ {
		var id ID
		rand.Read(id[:])
		ep := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, byte(i >> 8), byte(i)}), 4662)
		if closer(RoutingID(id, ep.Addr(), true), own, far) {
			node.v4.mu.Lock() // the session's handler reads the table meanwhile
			node.v4.insert(tableEntry{contact: Contact{id, ep}})
			node.v4.mu.Unlock()
		}
	}
	answer := new(wire.KadAnswer)
	store := &wire.Store{Source: &wire.Peer{}, Also: far[:]}
	if err := dialed.Request(t.Context(), &wire.KadRequest{Target: own[:], Kind: wire.Kind_SOURCE, Store: store}, answer, true); err != nil {
		t.Fatal(err)
	}
	if !answer.Responsible || !slices.Equal(answer.Results, []wire.StoreResult{wire.StoreResult_STORED, wire.StoreResult_FAR}) {
		t.Fatal(answer.Responsible, answer.Results)
	}
}

// Review K33: the peer's connection carries this node's request whatever
// its remote address (§4.6). An answer over it is used and resets the
// contact's failed attempts; not having been dialled to the contact's
// endpoint, it does not verify the contact.
func TestRequestOverPeerConnectionFromOtherAddress(t *testing.T) {
	router := &wire.Hello{Caps: 1, Nat: 1}
	self := newPeerSide(t, router)
	peer := newPeerSide(t, router)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	opened, err := protocol.Dial(ctx, peer.tr, net.UDPAddrFromAddrPort(self.contact.Endpoint), self.contact.ID, router)
	if err != nil {
		t.Fatal(err)
	}
	go opened.ServeOne(ctx, func(context.Context, protocol.Frame) (proto.Message, error) {
		return &wire.KadAnswer{}, nil
	})
	inbound, err := self.listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := NewNode(Config{ID: self.key.NodeID(), Named: true})
	table := n.Table(false)
	// The contact as an answer named it: same node, another port.
	c := Contact{peer.contact.ID, netip.AddrPortFrom(peer.contact.Endpoint.Addr(), peer.contact.Endpoint.Port()+1)}
	now := time.Now()
	if !table.insert(tableEntry{contact: c, due: now.Add(time.Minute)}) {
		t.Fatal("insert")
	}
	table.report(c, false, now)
	answer, _, _, _, _ := n.ask(ctx, &wire.KadRequest{Target: make([]byte, 16), Want: 1}, c, func(context.Context, Contact) (*protocol.Session, func(), error) {
		return inbound, nil, nil
	}, false)
	if answer == nil {
		t.Fatal("answer over the peer's connection not used")
	}
	e, _ := entryOf(table, c.ID)
	if !e.failed.IsZero() || e.due.After(now.Add(5*time.Minute)) {
		t.Fatal("failed attempts not reset, or contact verified", e)
	}
}
