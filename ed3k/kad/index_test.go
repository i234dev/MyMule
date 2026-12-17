package kad

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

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
