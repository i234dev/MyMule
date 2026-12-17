package protocol

import (
	"context"
	"errors"
	"io"
	"runtime"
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

// Review F1: exchanges declaring 1 MiB without sending it hold neither memory
// nor more than the connection's body budget; the peer stalls only itself.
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
		if _, err := stream.Write(megabyteHeader); err != nil {
			t.Fatal(err)
		}
	}
	for session.bodies.available() != 0 {
		select {
		case <-ctx.Done():
			t.Fatalf("budget left %d", session.bodies.available())
		case <-time.After(10 * time.Millisecond):
		}
	}
	time.Sleep(100 * time.Millisecond) // let the other readers reach the budget
	if allocated := totalAlloc() - before; allocated > 16<<20 {
		t.Fatalf("%d exchanges declaring 1 MiB allocated %d bytes", streams, allocated)
	}
	if free := session.bodies.available(); free != 0 {
		t.Fatalf("budget %d", free)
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
