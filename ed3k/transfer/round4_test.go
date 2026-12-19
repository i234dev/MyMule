package transfer

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/internal/checkpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

var errDestination = errors.New("temporary write failure")

// A sequential writer cannot undo the prefix written before a move.
type reviewWriter struct {
	bytes.Buffer
	lost chan struct{}
}

func (w *reviewWriter) Write(b []byte) (int, error) {
	if w.Len() == 0 {
		w.Buffer.Write(b[:123])
		close(w.lost)
		time.Sleep(40 * time.Millisecond)
		return 123, errDestination
	}
	return w.Buffer.Write(b)
}

func TestMovePreservesPartialWriteError(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dialed, incoming := sameServer(t, ctx, 2)
	f := threeBlockFile(t)
	for _, s := range incoming {
		u := &scriptedUploader{file: f}
		go s.ServeExchange(ctx, nil, u.serve)
	}
	d, _ := NewDownloader(checkpoint.File{}, false)
	dst := &reviewWriter{lost: make(chan struct{})}
	d.lost = func(s *protocol.Session) <-chan struct{} {
		if s == dialed[0] {
			return dst.lost
		}
		return nil
	}
	d.Moved = func(context.Context, *protocol.Session) (*protocol.Session, error) { return dialed[1], nil }
	err := d.Download(ctx, dialed[0], f.Root(), f.Size(), dst)
	if !errors.Is(err, errDestination) || dst.Len() != 123 {
		t.Fatalf("wrote %d bytes, error %v", dst.Len(), err)
	}
}

func TestAllSourcesMissingHashes(t *testing.T) {
	t.Run("different peers", func(t *testing.T) { checkMissingHashes(t, false) })
	t.Run("same peer", func(t *testing.T) { checkMissingHashes(t, true) })
}

func checkMissingHashes(t *testing.T, samePeer bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	f := threeBlockFile(t)
	var sessions, incoming []*protocol.Session
	if samePeer {
		sessions, incoming = sameServer(t, ctx, 2)
	} else {
		for range 2 {
			s, i := sessionPair(t, ctx)
			sessions = append(sessions, s)
			incoming = append(incoming, i)
		}
	}
	for _, i := range incoming {
		u := &scriptedUploader{file: f, hash: func(s *transport.Stream, req *wire.HashRequest) bool {
			protocol.WriteFrame(s, &wire.Error{Code: wire.Error_NOT_FOUND}, false)
			return true
		}}
		go i.ServeExchange(ctx, nil, u.serve)
	}
	d, _ := NewDownloader(checkpoint.File{}, false)
	err := d.Assemble(ctx, sessions, f.Root(), f.Size(), &memStorage{b: make([]byte, f.Size())}, nil)
	if !errors.Is(err, ErrIncomplete) || ctx.Err() != nil {
		t.Fatalf("no source could supply hashes: %v", err)
	}
}

func TestRetryReservesReadCapacity(t *testing.T) {
	data := bytes.Repeat([]byte{7}, 4*filehash.PieceSize)
	f := sharedOf(t, data)
	gate := make(chan struct{})
	defer close(gate)
	f.reader = stuckReader{bytes.NewReader(data), gate}
	d := newDisk(25 * time.Millisecond)
	for i := 0; i < 3; i++ {
		readVerified(f, blockRange{uint64(i) * filehash.PieceSize, filehash.BlockSize}, d)
	}
	d.retry(f)
	if n := d.inFlight.Load(); n != maxHungReads {
		t.Fatalf("reserved %d reads, want %d", n, maxHungReads)
	}
	if d.reserveRead() {
		t.Fatal("extra read admitted while all permits held")
	}
}

// A worker started by SlotOffer can finish before the initial dials return.
func TestOfferCompletesWhileWaitingForLateSource(t *testing.T) {
	t.Run("offer first", func(t *testing.T) { checkOfferAndLate(t, false) })
	t.Run("dials first", func(t *testing.T) { checkOfferAndLate(t, true) })
}

func checkOfferAndLate(t *testing.T, dialsFirst bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	f := threeBlockFile(t)
	root := f.Root()
	d, _ := NewDownloader(checkpoint.File{}, false)
	a, ai := sessionPair(t, ctx)
	d.remember(uploadID{a.PeerNodeID(), root}, time.Hour)
	go a.Serve(ctx, nil, func(ctx context.Context, s *transport.Stream, frame protocol.Frame) error {
		return d.Offer(ctx, a, s, frame)
	})
	dst := &memStorage{b: make([]byte, f.Size())}
	result := make(chan error, 1)
	late := make(chan *protocol.Session)
	go func() { result <- d.AssembleFrom(ctx, nil, late, root, f.Size(), dst, nil) }()
	for {
		d.mu.Lock()
		ready := len(d.jobs[root]) != 0
		d.mu.Unlock()
		if ready {
			break
		}
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		time.Sleep(time.Millisecond)
	}
	s, err := ai.OpenOffer(ctx, &wire.SlotOffer{Root: root[:]})
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	s.SetDeadline(deadline)
	frame, err := protocol.ReadFrame(s)
	if err != nil || frame.Type != protocol.TypeFileRequest {
		t.Fatal(err, frame.Type)
	}
	if dialsFirst {
		close(late)
		select {
		case err := <-result:
			t.Fatalf("discarded an accepted offer: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
	}
	u := &scriptedUploader{file: f}
	if err := u.serve(ctx, s, frame); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err != nil || !bytes.Equal(dst.b, wholeFile(f)) {
			t.Fatal("offer failed to complete job", err)
		}
	case <-time.After(time.Second):
		if !dialsFirst {
			close(late)
		}
		t.Fatalf("job waited for a late dial despite completed offer, result after closing channel: %v", <-result)
	}
}

// A second source can still be closing its file stream after the first
// reports completion. Both uploaders should see done and close normally.
func TestCompletionLetsOtherStreamsClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	f := threeBlockFile(t)
	a, ai := sessionPair(t, ctx)
	b, bi := sessionPair(t, ctx)
	slow := &scriptedUploader{file: f, afterDone: func(*transport.Stream) { time.Sleep(75 * time.Millisecond) }}
	fast := &scriptedUploader{file: f}
	results := make(chan error, 2)
	go func() { results <- ai.ServeExchange(ctx, nil, slow.serve) }()
	go func() { results <- bi.ServeExchange(ctx, nil, fast.serve) }()
	d, _ := NewDownloader(checkpoint.File{}, false)
	err := d.Assemble(ctx, []*protocol.Session{a, b}, f.Root(), f.Size(), &memStorage{b: make([]byte, f.Size())}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatalf("uploader did not close normally: %v", err)
		}
	}
}

// Each file holds the turn the other file needs. Neither uploader has hashes.
func TestMissingHashesAcrossJobs(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	a, ai := sessionPair(t, ctx)
	b, bi := sessionPair(t, ctx)
	d, _ := NewDownloader(checkpoint.File{}, false)
	waiting := make(chan struct{}, 2)
	proceed := make(chan struct{})
	files := []*SharedFile{threeBlockFile(t), sharedOf(t, make([]byte, filehash.BlockSize+1))}
	serve := func(ctx context.Context, s *transport.Stream, frame protocol.Frame) error {
		req := new(wire.FileRequest)
		if err := frame.Decode(req); err != nil {
			return err
		}
		f := files[0]
		if filehash.Digest(req.Root) == files[1].Root() {
			f = files[1]
		}
		select {
		case waiting <- struct{}{}:
		case <-proceed:
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case <-proceed:
		case <-ctx.Done():
			return ctx.Err()
		}
		u := &scriptedUploader{file: f, hash: func(s *transport.Stream, _ *wire.HashRequest) bool {
			protocol.WriteFrame(s, &wire.Error{Code: wire.Error_NOT_FOUND}, false)
			return true
		}}
		return u.serve(ctx, s, frame)
	}
	go ai.Serve(ctx, nil, serve)
	go bi.Serve(ctx, nil, serve)
	result := make(chan error, 2)
	late := []chan *protocol.Session{make(chan *protocol.Session), make(chan *protocol.Session)}
	peers := []*protocol.Session{a, b}
	for i, f := range files {
		go func() {
			result <- d.AssembleFrom(ctx, peers[i:i+1], late[i], f.Root(), f.Size(), &memStorage{b: make([]byte, f.Size())}, nil)
		}()
	}
	for range 2 {
		select {
		case <-waiting:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	for i, ch := range late {
		select {
		case ch <- peers[1-i]:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		close(ch)
	}
	close(proceed)
	for range 2 {
		if err := <-result; !errors.Is(err, ErrIncomplete) {
			t.Error(err)
		}
	}
}
