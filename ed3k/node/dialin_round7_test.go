package node

import (
	"context"
	"net"
	"testing"
	"time"

	"mymule/ed3k/kad"
	"mymule/ed3k/protocol"
)

// Review K47, §10.2 Contacts that dialled in: an open node with an empty
// table checks the ROUTERs that dial in, at their observed addresses, and
// does not stay empty.
func TestEmptyTableLearnsDialIns(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	n, contact := openRouterAt(t, net.IPv4(127, 0, 0, 1))
	want := make(map[kad.ID]kad.Contact)
	for range 5 {
		router, c := openRouterAt(t, net.IPv4(127, 0, 0, 1))
		if _, err := router.Connect(ctx, contact); err != nil {
			t.Fatal(err)
		}
		want[c.ID] = c
	}
	connect := func(ctx context.Context, c kad.Contact) (*protocol.Session, func(), error) {
		s, err := n.Connect(ctx, c)
		return s, nil, err
	}
	for {
		n.routing.Maintain(ctx, false, connect)
		found := n.routing.Table(false).Closest(n.id, 10)
		if len(found) == len(want) {
			for _, c := range found {
				if want[c.ID] != c {
					t.Fatal("contact at an address not observed", c)
				}
			}
			return
		}
		if ctx.Err() != nil {
			t.Fatalf("%d of %d dialled-in ROUTERs in the table", len(found), len(want))
		}
		time.Sleep(20 * time.Millisecond)
	}
}
