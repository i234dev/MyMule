package protocol

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	wire "mymule/ed3k/proto"
)

// waitInUse waits until cond holds for the budget's room in use.
func waitInUse(t *testing.T, ctx context.Context, b *bodyBudget, cond func(int) bool) int {
	t.Helper()
	for {
		used := b.inUse()
		if cond(used) {
			return used
		}
		select {
		case <-ctx.Done():
			t.Fatalf("body memory %d", used)
		case <-time.After(2 * time.Millisecond):
		}
	}
}

// Review W3: a request keeps its room in the connection's body budget,
// its decompressed copy included, until its answer is sent.
func TestRequestKeepsRoomUntilAnswered(t *testing.T) {
	ctx := testContext(t)
	server, key := testTransport(t)
	l := testListener(t, server)
	client, _ := testTransport(t)
	conn := dialRaw(t, ctx, client, l.Addr(), key)
	rawHello(t, ctx, conn)
	session, err := l.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const plain = 200 << 10
	decoded := make(chan int, 1)
	release := make(chan struct{})
	go session.Serve(ctx, func(_ context.Context, f Frame) (proto.Message, error) {
		request := new(wire.KadRequest)
		if err := f.Decode(request); err != nil {
			return nil, err
		}
		decoded <- len(request.Target)
		<-release
		return &wire.KadAnswer{}, nil
	}, nil)
	stream := openTestStream(t, ctx, conn)
	if err := sendAndClose(stream, &wire.KadRequest{Target: make([]byte, plain)}, true); err != nil {
		t.Fatal(err)
	}
	if n := <-decoded; n != plain {
		t.Fatalf("decoded %d bytes", n)
	}
	if used := session.bodies.inUse(); used < plain {
		t.Fatalf("a request being handled holds %d bytes of room, want ≥ %d", used, plain)
	}
	close(release)
	if f := readTestFrame(t, stream); f.Type != TypeKadAnswer {
		t.Fatalf("answer type %d", f.Type)
	}
	waitInUse(t, ctx, session.bodies, func(used int) bool { return used == 0 })
}

// Review W3: all connections together claim at most processBodyBudget; a
// claim beyond it fails at once, and room returned is claimable again.
func TestProcessBodyBudget(t *testing.T) {
	var readers []*bodyReader
	defer func() {
		for _, r := range readers {
			r.done()
		}
	}()
	claimed, failed := 0, false
	for range processBodyBudget/connBodyBudget + 2 {
		r := newBodyBudget().start(nil)
		readers = append(readers, r)
		if err := r.grow(connBodyBudget); err != nil {
			if !errors.Is(err, ErrBodyBudget) {
				t.Fatal(err)
			}
			failed = true
			break
		}
		claimed += connBodyBudget
	}
	if !failed || claimed > processBodyBudget {
		t.Fatalf("claimed %d of %d without failing", claimed, processBodyBudget)
	}
	readers[0].done()
	if err := readers[len(readers)-1].grow(connBodyBudget); err != nil {
		t.Fatalf("room returned is not claimable: %v", err)
	}
}

// Review W4: a reader that finished its body is never given up, nor its
// stream cancelled, for an older reader that needs room.
func TestFinishedReaderIsNeverCancelled(t *testing.T) {
	b := newBodyBudget()
	cancelled := make([]bool, 2)
	older := b.start(func() { cancelled[0] = true })
	newer := b.start(func() { cancelled[1] = true })
	if err := newer.grow(connBodyBudget); err != nil {
		t.Fatal(err)
	}
	if newer.finish() {
		t.Fatal("given up before finishing")
	}
	if err := older.grow(1); !errors.Is(err, ErrBodyBudget) {
		t.Fatalf("older reader took a finished reader's room: %v", err)
	}
	if cancelled[0] || cancelled[1] || newer.givenUp() {
		t.Fatalf("cancelled %v", cancelled)
	}
	// A given-up reader that finished before the cancellation ran keeps
	// its stream: interrupt checks under the reader's lock.
	b2 := newBodyBudget()
	var hit bool
	r := b2.start(func() { hit = true })
	b2.mu.Lock()
	r.given = true
	b2.mu.Unlock()
	if !r.finish() {
		t.Fatal("finish did not report the give-up")
	}
	r.interrupt()
	if hit {
		t.Fatal("finished reader cancelled")
	}
	for _, r := range []*bodyReader{older, newer, r} {
		r.done()
	}
}

// Review W5: an answer this node cannot hold is a local refusal: Request
// returns ErrBodyBudget, the connection stays open and later requests work.
func TestAnswerOverBudgetIsLocalRefusal(t *testing.T) {
	ctx := testContext(t)
	server, key := testTransport(t)
	l := testListener(t, server)
	client, _ := testTransport(t)
	go func() {
		s, err := l.Accept(ctx)
		if err != nil {
			return
		}
		_ = s.Serve(ctx, func(_ context.Context, f Frame) (proto.Message, error) {
			request := new(wire.KadRequest)
			if err := f.Decode(request); err != nil {
				return nil, err
			}
			return &wire.KadAnswer{Nodes4: make([]byte, request.Want)}, nil
		}, nil)
	}()
	session, err := Dial(ctx, client, l.Addr().(*net.UDPAddr), key.NodeID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	session.bodies.setLimit(64 << 10)
	err = session.Request(ctx, &wire.KadRequest{Want: 512 << 10}, new(wire.KadAnswer), false)
	if !errors.Is(err, ErrBodyBudget) {
		t.Fatalf("answer over the budget: %v", err)
	}
	answer := new(wire.KadAnswer)
	if err := session.Request(ctx, &wire.KadRequest{Want: 1 << 10}, answer, false); err != nil || len(answer.Nodes4) != 1<<10 {
		t.Fatalf("request after a refusal: %v", err)
	}
	if session.Context().Err() != nil {
		t.Fatal("connection closed")
	}
}
