package protocol

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	wire "mymule/ed3k/proto"
	"mymule/ed3k/transport"
)

// megabyteHeader declares a 1 MiB Hello body.
var megabyteHeader = []byte{2, 0x80, 0x80, 0x40}

func totalAlloc() uint64 {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.TotalAlloc
}

// Review F1: a header alone must not allocate the body it declares.
func TestReadFrameAllocatesOnlyArrivingBytes(t *testing.T) {
	const readers = 64
	var writers []*io.PipeWriter
	done := make(chan error, readers)
	before := totalAlloc()
	for range readers {
		r, w := io.Pipe()
		writers = append(writers, w)
		go func() {
			_, err := ReadFrame(r)
			done <- err
		}()
		// Each Write returns once the reader consumed it: after the last
		// one the reader has allocated and waits for more body bytes.
		if _, err := w.Write(append(megabyteHeader, 'x')); err != nil {
			t.Fatal(err)
		}
	}
	allocated := totalAlloc() - before
	for _, w := range writers {
		w.Close()
	}
	for range readers {
		if err := <-done; !errors.Is(err, ErrMalformed) {
			t.Fatalf("short body: %v", err)
		}
	}
	if allocated > 4<<20 {
		t.Fatalf("%d headers declaring 1 MiB allocated %d bytes", readers, allocated)
	}
}

func TestReadFrameGrowsToTheDeclaredSize(t *testing.T) {
	r, w := io.Pipe()
	go func() {
		w.Write(megabyteHeader)
		for range MaxBodySize / 1000 {
			w.Write(make([]byte, 1000))
		}
		w.Write(make([]byte, MaxBodySize%1000))
		w.Write([]byte("next"))
	}()
	frame, err := ReadFrame(r)
	if err != nil || len(frame.body) != MaxBodySize {
		t.Fatalf("body %d: %v", len(frame.body), err)
	}
	var rest [4]byte
	if _, err := io.ReadFull(r, rest[:]); err != nil || string(rest[:]) != "next" {
		t.Fatalf("bytes after the frame: %q %v", rest, err)
	}
}

// kadRequestHeader declares a 1 MiB KadRequest body.
var kadRequestHeader = []byte{byte(TypeKadRequest) << 1, 0x80, 0x80, 0x40}

// Review F1: exchanges declaring 1 MiB without sending it hold no memory
// beyond the first chunk each; the peer stalls only itself.
func TestSessionBodyBudgetBoundsDeclaredBodies(t *testing.T) {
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
	serveCtx, stop := context.WithCancel(ctx)
	defer stop()
	before := totalAlloc()
	go session.Serve(serveCtx, func(context.Context, Frame) (proto.Message, error) { return &wire.KadAnswer{}, nil }, nil)
	const streams = transport.MaxPeerExchanges - 1
	for range streams {
		stream := openTestStream(t, ctx, conn)
		if _, err := stream.Write(kadRequestHeader); err != nil {
			t.Fatal(err)
		}
	}
	for session.bodies.inUse() != streams*bodyChunk {
		select {
		case <-ctx.Done():
			t.Fatalf("body memory %d", session.bodies.inUse())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if allocated := totalAlloc() - before; allocated > 16<<20 {
		t.Fatalf("%d exchanges declaring 1 MiB allocated %d bytes", streams, allocated)
	}
}

// Review T10: bodies whose bytes do arrive beyond the connection's budget
// give up the newest exchanges with Error{BUSY} at once; the budget is never
// exceeded and the older exchanges complete.
func TestSessionBodyBudgetGivesUpNewestExchange(t *testing.T) {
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
	go session.Serve(ctx, func(context.Context, Frame) (proto.Message, error) { return &wire.KadAnswer{}, nil }, nil)
	const streams = connBodyBudget/MaxBodySize + 4
	var opened []*transport.Stream
	body := make([]byte, MaxBodySize-1)
	base := session.bodies.seqNow()
	for range streams {
		stream := openTestStream(t, ctx, conn)
		if _, err := stream.Write(kadRequestHeader); err != nil {
			t.Fatal(err)
		}
		opened = append(opened, stream)
		// Wait until the peer started this body, so the order is known.
		for session.bodies.seqNow() < base+uint64(len(opened)) {
			time.Sleep(time.Millisecond)
		}
	}
	peak := make(chan int)
	go func() {
		high := 0
		defer func() { peak <- high }()
		for ctx.Err() == nil {
			high = max(high, session.bodies.inUse())
			select {
			case <-ctx.Done():
			case <-time.After(time.Millisecond):
			}
			if session.bodies.inUse() == 0 && high > 0 {
				return
			}
		}
	}()
	results := make(chan error, streams)
	for i, stream := range opened {
		go func() {
			_, err := stream.Write(body)
			if err == nil {
				_, err = stream.Write([]byte{0}) // the last byte
			}
			_ = stream.Close()
			frame, rerr := ReadFrame(stream)
			if rerr != nil {
				results <- fmt.Errorf("exchange %d: %v (write %v)", i, rerr, err)
				return
			}
			if frame.Type == TypeError {
				answer := new(wire.Error)
				_ = frame.Decode(answer)
				if answer.Code != wire.Error_BUSY {
					results <- fmt.Errorf("exchange %d: error %v", i, answer.Code)
					return
				}
				results <- fmt.Errorf("busy %d", i)
				return
			}
			results <- nil
		}()
	}
	busy, ok := 0, 0
	for range streams {
		err := <-results
		switch {
		case err == nil:
			ok++
		case strings.HasPrefix(err.Error(), "busy "):
			busy++
		default:
			t.Error(err)
		}
	}
	if busy == 0 || ok < connBodyBudget/MaxBodySize-1 {
		t.Fatalf("%d answered, %d busy", ok, busy)
	}
	if high := <-peak; high > connBodyBudget {
		t.Fatalf("body memory peaked at %d", high)
	}
	if conn.Context().Err() != nil {
		t.Fatal("connection closed")
	}
}

func TestBodyBudgetPicksNewestReader(t *testing.T) {
	b := newBodyBudget()
	cancelled := make([]bool, 3)
	var readers []*bodyReader
	for i := range 3 {
		readers = append(readers, b.start(func() { cancelled[i] = true }))
	}
	if err := readers[0].grow(connBodyBudget / 2); err != nil {
		t.Fatal(err)
	}
	if err := readers[2].grow(connBodyBudget / 2); err != nil {
		t.Fatal(err)
	}
	// The newest reader asks for more: it is given up itself, nobody else.
	if err := readers[2].grow(1); !errors.Is(err, ErrBodyBudget) {
		t.Fatalf("newest grew: %v", err)
	}
	if cancelled[0] || cancelled[1] || cancelled[2] {
		t.Fatalf("cancelled %v", cancelled)
	}
	// An older reader takes the newest one's room.
	if err := readers[1].grow(1); err != nil {
		t.Fatal(err)
	}
	if !cancelled[2] || cancelled[0] || cancelled[1] || !readers[2].givenUp() {
		t.Fatalf("cancelled %v", cancelled)
	}
	if err := readers[2].grow(1); !errors.Is(err, ErrBodyBudget) {
		t.Fatalf("given-up reader grew: %v", err)
	}
	if used := b.inUse(); used != connBodyBudget/2+1 {
		t.Fatalf("in use %d", used)
	}
	for _, r := range readers {
		r.done()
	}
	if used := b.inUse(); used != 0 {
		t.Fatalf("in use %d after done", used)
	}
}

// Review F4: an answer the peer never reads ends with the request timeout
// even when the serving context has no deadline.
func TestServeAnswerHasWriteDeadline(t *testing.T) {
	saved := requestTimeout
	requestTimeout = 300 * time.Millisecond
	t.Cleanup(func() { requestTimeout = saved })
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
	stream := openTestStream(t, ctx, conn)
	if err := sendAndClose(stream, &wire.KadRequest{}, false); err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() {
		served <- session.ServeOne(context.Background(), func(context.Context, Frame) (proto.Message, error) {
			return &wire.KadAnswer{Nodes4: make([]byte, MaxBodySize-64)}, nil
		})
	}()
	select {
	case err := <-served:
		if err == nil {
			t.Fatal("unread answer reported as sent")
		}
	case <-ctx.Done():
		t.Fatal("unread answer held the exchange")
	}
}

// Review T10: concurrent answers whose declared lengths together exceed the
// connection's body memory must still all arrive. A reader that waited for
// room without reading left its bytes in the QUIC connection window and
// starved the exchanges holding the room: every one timed out after 30 s.
func TestConcurrentLargeAnswersDoNotDeadlock(t *testing.T) {
	for _, c := range []struct {
		name  string
		count int
		size  int
		over  bool // the answers exceed the initiator's budget together
	}{
		{"8x1MiB", 8, MaxBodySize - 16, false},
		{"16x300KiB", 16, 300 << 10, false},
		{"64x100KiB", 64, 100 << 10, false},
		// Review W10: 40 MiB of answers against the 16 MiB budget. The
		// newest readers give up (ErrBodyBudget, a local refusal) so the
		// older ones finish; nobody waits for room, nothing deadlocks.
		{"40x1MiB", 40, MaxBodySize - 16, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			server, key := testTransport(t)
			l := testListener(t, server)
			client, _ := testTransport(t)
			accepted := make(chan *Session, 1)
			go func() {
				s, err := l.Accept(ctx)
				if err != nil {
					t.Error(err)
				}
				accepted <- s
			}()
			session, err := Dial(ctx, client, l.Addr().(*net.UDPAddr), key.NodeID(), nil)
			if err != nil {
				t.Fatal(err)
			}
			served := <-accepted
			if served == nil {
				return
			}
			go served.Serve(ctx, func(context.Context, Frame) (proto.Message, error) {
				return &wire.KadAnswer{Nodes4: make([]byte, c.size)}, nil
			}, nil)
			start := time.Now()
			errs := make(chan error, c.count)
			for range c.count {
				go func() {
					answer := new(wire.KadAnswer)
					err := session.Request(ctx, &wire.KadRequest{}, answer, false)
					if err == nil && len(answer.Nodes4) != c.size {
						err = fmt.Errorf("answer of %d bytes", len(answer.Nodes4))
					}
					errs <- err
				}()
			}
			answered, refused := 0, 0
			for range c.count {
				err := <-errs
				switch {
				case err == nil:
					answered++
				case c.over && errors.Is(err, ErrBodyBudget):
					refused++
				default:
					t.Fatalf("after %v: %v", time.Since(start), err)
				}
			}
			if c.over && (answered < connBodyBudget/MaxBodySize/2 || refused == 0 || session.Context().Err() != nil) {
				t.Fatalf("%d answered, %d refused", answered, refused)
			}
			if used := session.bodies.inUse(); used != 0 {
				t.Fatalf("%d bytes of room still held", used)
			}
			t.Logf("%d answers, %d refused locally, in %v", answered, refused, time.Since(start))
		})
	}
}
