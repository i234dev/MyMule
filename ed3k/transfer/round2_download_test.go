package transfer

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"mymule/ed3k/internal/checkpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

// X18: a FileStatus crossing FileRequest{done} doesn't fail a verified
// download.
func TestStatusCrossingDoneAfterVerifiedFile(t *testing.T) {
	u := &scriptedUploader{file: threeBlockFile(t)}
	u.afterDone = func(s *transport.Stream) {
		protocol.WriteFrame(s, &wire.FileStatus{Ping: true}, false)
		protocol.WriteFrame(s, &wire.FileStatus{Have: []byte{}}, false)
	}
	d, s, got, err := runScripted(t, u)
	if err != nil || !bytes.Equal(got, wholeFile(u.file)) {
		t.Fatal("verified download failed by a crossing FileStatus:", err)
	}
	expectNoPenalty(t, d, s, u.file)
}

// X19, X35: NOT_FOUND, and a BUSY saying a lower count fits at once
// (retry_after 0), lower the count at once; the source isn't dropped
// (§12.4).
func TestHashRefusalsLowerTheCount(t *testing.T) {
	for _, refusal := range []*wire.Error{{Code: wire.Error_NOT_FOUND}, {Code: wire.Error_BUSY}} {
		u := &scriptedUploader{file: threeBlockFile(t)}
		u.hash = func(s *transport.Stream, req *wire.HashRequest) bool {
			if req.Count == 1 {
				return false
			}
			protocol.WriteFrame(s, refusal, false)
			return true
		}
		d, s, got, err := runScripted(t, u)
		if err != nil || !bytes.Equal(got, wholeFile(u.file)) {
			t.Fatal(refusal.Code, err)
		}
		if len(u.hashes) < 2 || u.hashes[0] != 3 || u.hashes[1] != 1 {
			t.Fatal("count not lowered", u.hashes)
		}
		expectNoPenalty(t, d, s, u.file)
	}
}

// sameServer dials one uploader n times, from n clients.
func sameServer(t *testing.T, ctx context.Context, n int) (dialed, incoming []*protocol.Session) {
	t.Helper()
	server, key := transferTransport(t)
	listener, err := protocol.Listen(server, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	for range n {
		client, _ := transferTransport(t)
		d, err := protocol.Dial(ctx, client, listener.Addr().(*net.UDPAddr), key.NodeID(), nil)
		if err != nil {
			t.Fatal(err)
		}
		in, err := listener.Accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		dialed, incoming = append(dialed, d), append(incoming, in)
	}
	return dialed, incoming
}

// memStorage is a Storage in memory.
type memStorage struct {
	mu sync.Mutex
	b  []byte
}

func (m *memStorage) ReadAt(p []byte, off int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if off >= int64(len(m.b)) {
		return 0, io.EOF
	}
	n := copy(p, m.b[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (m *memStorage) WriteAt(p []byte, off int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	copy(m.b[off:], p)
	return len(p), nil
}

// X19: in a job, a source refusing every value keeps its stream and gets
// FileRequest{done}, never a reset; the values and blocks come from another
// source.
func TestJobHashRefusalsGetValuesElsewhere(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	f := threeBlockFile(t)
	refusing := &scriptedUploader{file: f, hash: func(s *transport.Stream, req *wire.HashRequest) bool {
		protocol.WriteFrame(s, &wire.Error{Code: wire.Error_NOT_FOUND}, false)
		return true
	}}
	good := &scriptedUploader{file: f}
	a, ai := sessionPair(t, ctx)
	b, bi := sessionPair(t, ctx)
	ended := make(chan error, 1)
	go func() { ended <- ai.ServeExchange(ctx, nil, refusing.serve) }()
	go bi.ServeExchange(ctx, nil, good.serve)
	d, _ := NewDownloader(checkpoint.File{}, false)
	dst := &memStorage{b: make([]byte, f.Size())}
	if err := d.Assemble(ctx, []*protocol.Session{a, b}, f.Root(), f.Size(), dst, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dst.b, wholeFile(f)) {
		t.Fatal("assembled file differs")
	}
	if err := <-ended; err != nil {
		t.Fatal("refusing source's stream reset:", err)
	}
	refusing.mu.Lock()
	defer refusing.mu.Unlock()
	if n := len(refusing.requests); n == 0 || !refusing.requests[n-1].Done {
		t.Fatal("refusing source not released with done", refusing.requests)
	}
	if !d.allowed(uploadID{a.PeerNodeID(), f.Root()}, time.Now()) {
		t.Fatal("refusal penalised")
	}
}

// T11: a file stream whose connection is superseded moves to the kept
// connection at once, as a brief FileRequest for the same file, and goes on
// with the next block.
func TestFileStreamMovesToKeptConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dialed, incoming := sameServer(t, ctx, 2)
	f := threeBlockFile(t)
	lost := make(chan struct{})
	first := &scriptedUploader{file: f, before: func(s *transport.Stream, block uint64) bool {
		if block == 1 {
			close(lost)
			return false
		}
		return true
	}}
	kept := &scriptedUploader{file: f}
	var opened []*wire.FileRequest
	var mu sync.Mutex
	record := func(serve protocol.FileHandler) protocol.FileHandler {
		return func(ctx context.Context, s *transport.Stream, frame protocol.Frame) error {
			req := new(wire.FileRequest)
			frame.Decode(req)
			mu.Lock()
			opened = append(opened, req)
			mu.Unlock()
			return serve(ctx, s, frame)
		}
	}
	go incoming[0].ServeExchange(ctx, nil, record(first.serve))
	go incoming[1].ServeExchange(ctx, nil, record(kept.serve))
	d, _ := NewDownloader(checkpoint.File{}, false)
	d.lost = func(s *protocol.Session) <-chan struct{} {
		if s == dialed[0] {
			return lost
		}
		return nil
	}
	d.Moved = func(_ context.Context, old *protocol.Session) (*protocol.Session, error) {
		if old != dialed[0] {
			t.Error("moved from the wrong session")
		}
		return dialed[1], nil
	}
	var dst bytes.Buffer
	if err := d.Download(ctx, dialed[0], f.Root(), f.Size(), &dst); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dst.Bytes(), wholeFile(f)) {
		t.Fatal("moved download differs")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(opened) != 2 || !opened[1].Brief || !bytes.Equal(opened[1].Root, opened[0].Root) {
		t.Fatal("file stream not opened anew on the kept connection", opened)
	}
	kept.mu.Lock()
	defer kept.mu.Unlock()
	if len(kept.blocks) == 0 || kept.blocks[0] != 1 {
		t.Fatal("kept connection did not go on with the next block", kept.blocks)
	}
}
