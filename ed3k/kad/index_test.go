package kad

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// Review K3: no redial of an index node inside its back-off; the wait starts
// at 30 s and doubles per failed try up to 10 min.
func TestIndexRedialBackoff(t *testing.T) {
	n := NewNode(Config{})
	c := Contact{ID{7}, netip.MustParseAddrPort("127.0.0.1:9")}
	dials := 0
	refuse := func(context.Context, Contact) (*protocol.Session, func(), error) {
		dials++
		return nil, nil, errors.New("unreachable")
	}
	r := &wire.KadRequest{Target: make([]byte, 16), Kind: wire.Kind_SOURCE, Search: &wire.Query{}}
	if _, err := n.QueryIndex(t.Context(), r, c, refuse); err == nil || dials != 1 {
		t.Fatal(err, dials)
	}
	if _, err := n.QueryIndex(t.Context(), r, c, refuse); !errors.Is(err, ErrIndexBackoff) || dials != 1 {
		t.Fatal("redialled inside the back-off", err, dials)
	}
	x := &n.indexes
	now := time.Now()
	d := x.dial(c.ID)
	if d.wait != 2*indexRedialMin || d.next.Sub(now) > indexRedialMin {
		t.Fatal(d.wait, d.next.Sub(now))
	}
	for range 10 {
		x.failed(c.ID, now)
	}
	if d.wait != indexRedialMax {
		t.Fatal("wait not capped", d.wait)
	}
	if x.usable(c.ID, now.Add(9*time.Minute)) || !x.usable(c.ID, now.Add(indexRedialMax)) {
		t.Fatal("back-off window")
	}
}

// Review K13: one index node at a time, moving on only while it is
// unusable, and staying with the new one afterwards.
func TestPickIndexOneAtATime(t *testing.T) {
	n := NewNode(Config{})
	a := Contact{ID{1}, netip.MustParseAddrPort("127.0.0.1:1")}
	b := Contact{ID{2}, netip.MustParseAddrPort("127.0.0.1:2")}
	list := []Contact{a, b}
	now := time.Now()
	if c, ok := n.PickIndex(list, now); !ok || c != a {
		t.Fatal(c, ok)
	}
	n.indexes.failed(a.ID, now)
	if c, ok := n.PickIndex(list, now); !ok || c != b {
		t.Fatal("did not move on", c, ok)
	}
	if c, ok := n.PickIndex(list, now.Add(time.Hour)); !ok || c != b {
		t.Fatal("moved back without a reason", c, ok)
	}
	n.indexes.failed(b.ID, now.Add(time.Hour))
	n.indexes.failed(a.ID, now.Add(time.Hour))
	if _, ok := n.PickIndex(list, now.Add(time.Hour)); ok {
		t.Fatal("picked an index inside its back-off")
	}
}

// fakeIndex serves KadRequests on one connection with answer and counts
// them; its Connect reuses the one session.
func fakeIndex(t *testing.T, answer func() (proto.Message, error)) (Connect, Contact, *atomic.Int32) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	server, key := testTransport(t)
	client, _ := testTransport(t)
	listener, err := protocol.Listen(server, &wire.Hello{Caps: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	addr := listener.Addr().(*net.UDPAddr).AddrPort()
	self := Contact{key.NodeID(), netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())}
	served := new(atomic.Int32)
	go func() {
		incoming, err := listener.Accept(ctx)
		if err != nil {
			return
		}
		for incoming.ServeOne(ctx, func(context.Context, protocol.Frame) (proto.Message, error) {
			served.Add(1)
			return answer()
		}) == nil {
		}
	}()
	var session *protocol.Session
	connect := func(ctx context.Context, c Contact) (*protocol.Session, func(), error) {
		if session == nil {
			s, err := protocol.Dial(ctx, client, net.UDPAddrFromAddrPort(c.Endpoint), c.ID, nil)
			if err != nil {
				return nil, nil, err
			}
			session = s
		}
		return session, nil, nil
	}
	return connect, self, served
}

// Review K17: the index node's Error and a responsible = false answer are
// told apart (§11): BUSY keeps it in use and holds requests until
// retry_after, DENIED is a failed try that moves on, responsible = false is
// no failed try.
func TestIndexErrorAnswers(t *testing.T) {
	r := &wire.KadRequest{Target: make([]byte, 16), Kind: wire.Kind_SOURCE, Search: &wire.Query{}}
	other := Contact{ID{0xbb}, netip.MustParseAddrPort("127.0.0.1:9")}

	n := NewNode(Config{})
	connect, c, served := fakeIndex(t, func() (proto.Message, error) {
		return nil, &protocol.RemoteError{Code: wire.Error_BUSY, RetryAfter: 2 * time.Minute}
	})
	list := []Contact{c, other}
	n.PickIndex(list, time.Now())
	var remote *protocol.RemoteError
	if _, err := n.QueryIndex(t.Context(), r, c, connect); !errors.As(err, &remote) || remote.Code != wire.Error_BUSY {
		t.Fatal(err)
	}
	var busy *IndexBusyError
	if _, err := n.QueryIndex(t.Context(), r, c, connect); !errors.As(err, &busy) || served.Load() != 1 || time.Until(busy.Until) < time.Minute {
		t.Fatal("request repeated inside retry_after", err, served.Load())
	}
	if got, _ := n.PickIndex(list, time.Now()); got != c {
		t.Fatal("moved away from a BUSY index node", got)
	}

	n = NewNode(Config{})
	connect, c, _ = fakeIndex(t, func() (proto.Message, error) {
		return nil, &protocol.RemoteError{Code: wire.Error_DENIED}
	})
	list = []Contact{c, other}
	n.PickIndex(list, time.Now())
	if _, err := n.QueryIndex(t.Context(), r, c, connect); !errors.As(err, &remote) || remote.Code != wire.Error_DENIED {
		t.Fatal(err)
	}
	if got, _ := n.PickIndex(list, time.Now()); got != other {
		t.Fatal("stayed at an index node that refused this client", got)
	}

	n = NewNode(Config{})
	connect, c, served = fakeIndex(t, func() (proto.Message, error) { return &wire.KadAnswer{}, nil })
	list = []Contact{c, other}
	n.PickIndex(list, time.Now())
	for range 2 {
		if _, err := n.QueryIndex(t.Context(), r, c, connect); !errors.Is(err, ErrIndexNotResponsible) {
			t.Fatal(err)
		}
	}
	if got, _ := n.PickIndex(list, time.Now()); got != c || served.Load() != 2 {
		t.Fatal("responsible = false counted as a failed try", got, served.Load())
	}
}

// Review K29: after a normal connection end the 30 s redial gap does not
// make the client move to another index node for good (§11 one at a time);
// requests wait for the gap, the index node stays in use. A failed try
// still moves on.
func TestIndexKeptThroughRedialGap(t *testing.T) {
	n := NewNode(Config{})
	a := Contact{ID{1}, netip.MustParseAddrPort("8.8.8.8:4662")}
	b := Contact{ID{2}, netip.MustParseAddrPort("9.9.9.9:4662")}
	list := []Contact{a, b}
	now := time.Now()
	if c, ok := n.PickIndex(list, now); !ok || c != a {
		t.Fatal("first pick", c, ok)
	}
	x := &n.indexes
	x.mu.Lock()
	d := x.dial(a.ID)
	d.next, d.gap = now.Add(indexRedialMin), true // a connection open 60 s ended
	x.mu.Unlock()
	if c, ok := n.PickIndex(list, now); !ok || c != a {
		t.Fatal("moved during the redial gap", c, ok)
	}
	_, _, err := n.QueryIndexPage(t.Context(), &wire.KadRequest{Target: make([]byte, 16)}, a, func(context.Context, Contact) (*protocol.Session, func(), error) {
		t.Fatal("dialled inside the redial gap")
		return nil, nil, nil
	})
	var busy *IndexBusyError
	if !errors.As(err, &busy) || !busy.Until.Equal(now.Add(indexRedialMin)) {
		t.Fatal("redial gap answer", err)
	}
	x.mu.Lock()
	x.failed(a.ID, now)
	x.mu.Unlock()
	if c, ok := n.PickIndex(list, now); !ok || c != b {
		t.Fatal("stayed on an unreachable index node", c, ok)
	}
}

func TestIndexLocalRefusalDoesNotBackOff(t *testing.T) {
	n := NewNode(Config{})
	c := Contact{ID{7}, netip.MustParseAddrPort("127.0.0.1:9")}
	r := &wire.KadRequest{Target: make([]byte, 16), Kind: wire.Kind_SOURCE, Search: &wire.Query{}}
	refuse := func(context.Context, Contact) (*protocol.Session, func(), error) {
		return nil, nil, protocol.ErrBodyBudget
	}
	for range 2 {
		if _, err := n.QueryIndex(t.Context(), r, c, refuse); !errors.Is(err, protocol.ErrBodyBudget) {
			t.Fatal(err)
		}
	}
}
