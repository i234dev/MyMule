package protocol

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/identity"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/transport"
)

// peerNode is a transport with a protocol listener whose sessions, and the
// sessions given to serve, answer every KadRequest.
type peerNode struct {
	id  [identity.NodeIDSize]byte
	key *identity.NodeKey
	tr  *transport.Transport
	ln  *Listener
}

func (p *peerNode) addr() *net.UDPAddr { return p.ln.Addr().(*net.UDPAddr) }

// kadHandler answers a KadRequest with the answering node's ID, so a test
// sees which node served it.
func kadHandler(id [identity.NodeIDSize]byte) Handler {
	return func(context.Context, Frame) (proto.Message, error) {
		return &wire.KadAnswer{Nodes4: id[:]}, nil
	}
}

func (p *peerNode) serve(ctx context.Context, s *Session) {
	go func() { _ = s.Serve(ctx, kadHandler(p.id), nil) }()
}

func newPeerNode(t *testing.T, ctx context.Context, key *identity.NodeKey) *peerNode {
	t.Helper()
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
	p := &peerNode{id: key.NodeID(), key: key, tr: tr, ln: testListener(t, tr)}
	go func() {
		for {
			s, err := p.ln.Accept(ctx)
			if err != nil {
				return
			}
			p.serve(ctx, s)
		}
	}()
	return p
}

// orderedPeers returns two nodes, the first with the lower node ID.
func orderedPeers(t *testing.T, ctx context.Context) (lower, higher *peerNode) {
	t.Helper()
	a, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	aID, bID := a.NodeID(), b.NodeID()
	if bytes.Compare(aID[:], bID[:]) > 0 {
		a, b = b, a
	}
	return newPeerNode(t, ctx, a), newPeerNode(t, ctx, b)
}

// askKad sends a KadRequest on s and checks the peer's node answered it.
func askKad(t *testing.T, ctx context.Context, s *Session, want [identity.NodeIDSize]byte) {
	t.Helper()
	answer := new(wire.KadAnswer)
	if err := s.Request(ctx, &wire.KadRequest{Target: make([]byte, 32)}, answer, false); err != nil {
		t.Fatalf("KadRequest: %v", err)
	}
	if !bytes.Equal(answer.Nodes4, want[:]) {
		t.Fatal("KadRequest answered by the wrong node")
	}
}

// Review W1: the §10.2 check dial of a contact that dialled in goes out
// beside the contact's inbound connection. Whichever node ID is lower, the
// check completes its Hello, the session it returns says this node opened
// it, and a KadRequest on it is answered (over the kept connection when
// the check lost the §4.6 tie). The sessions of the first connection keep
// working too.
func TestCheckDialBesideInboundBothIDOrders(t *testing.T) {
	for _, c := range []struct {
		name       string
		higherDial bool // the higher ID checks the lower one, which dialled in
	}{
		{"higher checks lower", true},
		{"lower checks higher", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := testContext(t)
			lower, higher := orderedPeers(t, ctx)
			checker, contact := lower, higher
			if c.higherDial {
				checker, contact = higher, lower
			}
			// The contact dials in: the checker holds its inbound connection.
			first, err := Dial(ctx, contact.tr, checker.addr(), checker.id, nil)
			if err != nil {
				t.Fatal(err)
			}
			contact.serve(ctx, first)
			check, err := Dial(transport.WithCheckDial(ctx), checker.tr, contact.addr(), contact.id, nil)
			if err != nil {
				t.Fatalf("check dial: %v", err)
			}
			checker.serve(ctx, check)
			if !check.Initiated() || check.PeerNodeID() != contact.id {
				t.Fatal("check session does not prove the contact as dialled")
			}
			askKad(t, ctx, check, contact.id)
			askKad(t, ctx, first, checker.id)
			// The checker finds the kept connection's session either way.
			kept := WaitPeerSession(ctx, checker.tr, contact.id, true)
			if kept == nil {
				t.Fatal("no kept session at the checker")
			}
			askKad(t, ctx, kept, contact.id)
		})
	}
}

// Review W1: a simultaneous dial (§4.6) completes Hello on both connections
// in both completion orders: the losing connection is either admitted after
// the kept one (it loses before its Hello starts) or before it (it loses
// while its Hello is pending). Requests on all four sessions are answered.
func TestSimultaneousDialHelloInBothCompletionOrders(t *testing.T) {
	for _, c := range []struct {
		name        string
		lowerFirst  bool // the lower ID's connection completes first
		helloBefore bool // the first connection's Hello runs before the second dial
	}{
		{"kept first", true, false},
		{"loser first", false, false},
		{"kept first, Hello done", true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := testContext(t)
			lower, higher := orderedPeers(t, ctx)
			firstFrom, secondFrom := higher, lower
			if c.lowerFirst {
				firstFrom, secondFrom = lower, higher
			}
			firstTo, secondTo := secondFrom, firstFrom
			hello := func(from, to *peerNode, conn *transport.Conn) (*Session, error) {
				local, err := prepareHello(&wire.Hello{Agent: "dialler"})
				if err != nil {
					return nil, err
				}
				s, err := exchangeHello(ctx, conn, local, true)
				if err == nil {
					from.serve(ctx, s)
				}
				return s, err
			}
			// The second dial is marked as a check only to pass the local
			// reservation: on the wire it is a plain simultaneous dial.
			firstConn, err := firstFrom.tr.Dial(ctx, firstTo.addr(), firstTo.id)
			if err != nil {
				t.Fatal(err)
			}
			var firstSession *Session
			if c.helloBefore {
				if firstSession, err = hello(firstFrom, firstTo, firstConn); err != nil {
					t.Fatal(err)
				}
			}
			secondConn, err := secondFrom.tr.Dial(transport.WithCheckDial(ctx), secondTo.addr(), secondTo.id)
			if err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			var secondSession *Session
			var firstErr, secondErr error
			wg.Add(2)
			go func() {
				defer wg.Done()
				if firstSession == nil {
					firstSession, firstErr = hello(firstFrom, firstTo, firstConn)
				}
			}()
			go func() {
				defer wg.Done()
				secondSession, secondErr = hello(secondFrom, secondTo, secondConn)
			}()
			wg.Wait()
			if firstErr != nil || secondErr != nil {
				t.Fatalf("Hello: %v / %v", firstErr, secondErr)
			}
			// The connection the lower ID opened is kept on both nodes.
			lowerConn, higherConn := firstConn, secondConn
			if !c.lowerFirst {
				lowerConn, higherConn = secondConn, firstConn
			}
			select {
			case <-higherConn.Superseded():
			case <-ctx.Done():
				t.Fatal("the higher opener's connection did not lose")
			}
			if !lowerConn.Current() {
				t.Fatal("the lower opener's connection is not kept")
			}
			askKad(t, ctx, firstSession, firstTo.id)
			askKad(t, ctx, secondSession, secondTo.id)
			for _, p := range [][2]*peerNode{{lower, higher}, {higher, lower}} {
				s := WaitPeerSession(ctx, p[0].tr, p[1].id, true)
				if s == nil {
					t.Fatal("no kept session")
				}
				askKad(t, ctx, s, p[1].id)
			}
		})
	}
}

// Review W1: two nodes dialling each other at the same moment both get a
// working session.
func TestConcurrentDialsBothSucceed(t *testing.T) {
	for range 5 {
		ctx := testContext(t)
		lower, higher := orderedPeers(t, ctx)
		var wg sync.WaitGroup
		sessions := make([]*Session, 2)
		errs := make([]error, 2)
		for i, p := range [][2]*peerNode{{lower, higher}, {higher, lower}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sessions[i], errs[i] = Dial(ctx, p[0].tr, p[1].addr(), p[1].id, nil)
				if errs[i] == nil {
					p[0].serve(ctx, sessions[i])
				}
			}()
		}
		wg.Wait()
		for i, p := range [][2]*peerNode{{lower, higher}, {higher, lower}} {
			if errors.Is(errs[i], transport.ErrPeerConnected) {
				continue // The other dial was admitted first: no overlap this time.
			}
			if errs[i] != nil {
				t.Fatalf("dial: %v", errs[i])
			}
			askKad(t, ctx, sessions[i], p[1].id)
		}
	}
}

// Review W9: WaitPeerSession waits for an inbound connection still
// exchanging Hello, then returns its session whatever its address.
func TestWaitPeerSessionWaitsForHello(t *testing.T) {
	ctx := testContext(t)
	server, key := testTransport(t)
	l := testListener(t, server)
	go func() { _, _ = l.Accept(ctx) }()
	client, clientKey := testTransport(t)
	conn := dialRaw(t, ctx, client, l.Addr(), key)
	if PeerSession(server, clientKey.NodeID(), true) != nil {
		t.Fatal("PeerSession before Hello")
	}
	// The server admits the connection on the client's Finished.
	for server.PeerConn(clientKey.NodeID(), true) == nil && !server.PeerConnecting(clientKey.NodeID(), true) {
		select {
		case <-ctx.Done():
			t.Fatal("connection not admitted")
		case <-time.After(5 * time.Millisecond):
		}
	}
	got := make(chan *Session, 1)
	go func() { got <- WaitPeerSession(ctx, server, clientKey.NodeID(), true) }()
	time.Sleep(50 * time.Millisecond)
	rawHello(t, ctx, conn)
	s := <-got
	if s == nil || s.PeerNodeID() != clientKey.NodeID() || s.Initiated() {
		t.Fatal("WaitPeerSession did not return the inbound session")
	}
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if WaitPeerSession(short, server, key.NodeID(), true) != nil || WaitPeerSession(short, server, clientKey.NodeID(), false) != nil {
		t.Fatal("session for a peer or family without a connection")
	}
}
