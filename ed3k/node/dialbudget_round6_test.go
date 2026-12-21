package node

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
)

// Review6 dial MEDIUM, ip-diversity.md §2.5: node dials (slot-offer
// callbacks, Punch for a node, redials) count in the over-all-files row
// only. They share no count: hundreds of failed attempts for other nodes
// leave a fresh node dialable. Memory is bounded per dialled node.
func TestDialBudgetNodeScopes(t *testing.T) {
	b, clock := newTestBudget()
	host := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{byte(1 + i/250), byte(i % 250), 1, 1}), 4000)
	}
	// 64 nodes, each with dialNodeCap failed attempts at distinct hosts:
	// 1,024 node attempts in all (the shared cap was 512).
	i := 0
	for node := range 64 {
		scope := dialScope{node: kad.ID{0xc0, byte(node)}}
		for range dialNodeCap {
			c, err := b.begin(scope, host(i), kad.ID{byte(i), byte(i >> 8)})
			if err != nil {
				t.Fatalf("attempt %d for node %d refused: %v", i, node, err)
			}
			c.done(false)
			i++
		}
	}
	honest := ap("93.184.216.34:4662")
	mustBegin(t, b, dialScope{node: kad.ID{0xee}}, honest, 0xee).done(true)
	// One node's attempts are remembered up to dialNodeCap; then its
	// addresses are kept for later, except one that answered lately.
	full := dialScope{node: kad.ID{0xc0, 0}}
	d := mustRefuse(t, b, full, host(5000), 1)
	if want := clock.get().Add(dialWindow); !d.until.Equal(want) {
		t.Fatalf("kept until %v, want %v", d.until, want)
	}
	b.mu.Lock()
	b.reachedLocked(host(5001), kad.ID{2}, clock.get())
	b.mu.Unlock()
	mustBegin(t, b, full, host(5001), 2).done(false)
	// The over-all-files row still holds for node dials.
	for j := range 8 {
		mustBegin(t, b, dialScope{node: kad.ID{0xd0, byte(j)}}, ap("198.18.0.1:1"), byte(j)).done(false)
	}
	mustRefuse(t, b, dialScope{node: kad.ID{0xd1}}, ap("198.18.0.1:1"), 9)
	// An hour on, everything is forgotten: the per-node index is empty.
	clock.add(dialWindow)
	mustBegin(t, b, full, host(5000), 1).done(true)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.total != 0 || len(b.nodes) != 0 || len(b.hosts) != 0 {
		t.Fatalf("%d attempts, %d nodes, %d hosts left", b.total, len(b.nodes), len(b.hosts))
	}
}

// Review6 dial MEDIUM: queued downloaders whose slot-offer callbacks fail
// (an endpoint and two relays each, none answering) no longer hold up the
// callback of an honest downloader.
func TestFailingCallbacksLeaveHonestCallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client, _ := testNode(t, false)
	_, honest := testNode(t, false)
	// Loopback is private and exempt in the test network; count it here as
	// the public network counts public addresses.
	client.traversal.budget.exemptPrivate = false
	client.traversal.timing.direct = 300 * time.Millisecond
	client.traversal.timing.relayDial = 300 * time.Millisecond
	client.traversal.timing.relayAfter = 20 * time.Millisecond
	client.traversal.timing.answerWait = 300 * time.Millisecond
	client.traversal.timing.tries = 1
	// Nothing listens at 127.1.0.0/16: every attempt there fails.
	silent := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 1, byte(i >> 8), byte(i)}), 9)
	}
	const callbacks = 200
	var wg sync.WaitGroup
	sem := make(chan struct{}, 50)
	for c := range callbacks {
		var r4 []byte
		for k := 1; k <= 2; k++ {
			relay := kad.Contact{ID: kad.ID{0xa0, byte(c), byte(c >> 8), byte(k)}, Endpoint: silent(3*c + k)}
			r4 = endpoint.Append(append(r4, relay.ID[:]...), relay.Endpoint)
		}
		id := kad.ID{0xb0, byte(c), byte(c >> 8)}
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			if _, err := client.callback(ctx, id, silent(3*c), r4, nil); err == nil {
				panic(fmt.Sprintf("callback %d reached nobody", c))
			}
		})
	}
	wg.Wait()
	b := &client.traversal.budget
	b.mu.Lock()
	failed := b.total
	b.mu.Unlock()
	if failed < 512 {
		t.Fatalf("only %d failed node attempts counted", failed)
	}
	s, err := client.callback(ctx, honest.ID, honest.Endpoint, nil, nil)
	if err != nil || s.PeerNodeID() != honest.ID {
		t.Fatalf("honest callback held up after %d failed node attempts: %v", failed, err)
	}
}
