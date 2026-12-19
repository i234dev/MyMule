package transfer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/filehash"
	"mymule/ed3k/internal/checkpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

// X31, X35: in a job, a source refusing hash values BUSY with retry_after
// is asked again once that time passed, not sooner, and the one-source job
// completes: blocks skipped in a sweep are swept again.
func TestJobBusyRetriedAfterRetryAfter(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	f := threeBlockFile(t)
	var mu sync.Mutex
	var refusedAt time.Time
	var asked []time.Time
	src := &scriptedUploader{file: f, hash: func(s *transport.Stream, req *wire.HashRequest) bool {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, time.Now())
		if refusedAt.IsZero() {
			refusedAt = time.Now()
			protocol.WriteFrame(s, &wire.Error{Code: wire.Error_BUSY, RetryAfter: 1}, false)
			return true
		}
		return false
	}}
	a, ai := sessionPair(t, ctx)
	go ai.ServeExchange(ctx, nil, src.serve)
	d, _ := NewDownloader(checkpoint.File{}, false)
	dst := &memStorage{b: make([]byte, f.Size())}
	if err := d.Assemble(ctx, []*protocol.Session{a}, f.Root(), f.Size(), dst, nil); err != nil {
		t.Fatal("job failed after one transient BUSY:", err)
	}
	if !bytes.Equal(dst.b, wholeFile(f)) {
		t.Fatal("assembled file differs")
	}
	mu.Lock()
	defer mu.Unlock()
	src.mu.Lock()
	defer src.mu.Unlock()
	if len(asked) < 2 || asked[1].Sub(refusedAt) < time.Second {
		t.Fatal("asked again before retry_after", asked, refusedAt)
	}
	if src.hashes[1] >= src.hashes[0] {
		t.Fatal("count not lowered after the BUSY", src.hashes)
	}
}

// X35: a plain download honours a BUSY's retry_after on hash values: the
// lower count is asked once that time passed, not at once.
func TestHashBusyRetryAfterHonoured(t *testing.T) {
	var mu sync.Mutex
	var refusedAt, again time.Time
	u := &scriptedUploader{file: threeBlockFile(t)}
	u.hash = func(s *transport.Stream, req *wire.HashRequest) bool {
		mu.Lock()
		defer mu.Unlock()
		if refusedAt.IsZero() {
			refusedAt = time.Now()
			protocol.WriteFrame(s, &wire.Error{Code: wire.Error_BUSY, RetryAfter: 1}, false)
			return true
		}
		if again.IsZero() {
			again = time.Now()
		}
		return false
	}
	d, s, got, err := runScripted(t, u)
	if err != nil || !bytes.Equal(got, wholeFile(u.file)) {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if again.Sub(refusedAt) < time.Second {
		t.Fatal("asked again before retry_after:", again.Sub(refusedAt))
	}
	if len(u.hashes) < 2 || u.hashes[0] != 3 || u.hashes[1] != 1 {
		t.Fatal("count not lowered", u.hashes)
	}
	expectNoPenalty(t, d, s, u.file)
}

// X34: on a move (§4.6) the downloader doesn't reset the old stream: it
// opens the new one while the old is open, and once the uploader answered
// the new one and closed the old, the downloader closes its side too.
func TestMovedStreamClosedByUploader(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dialed, incoming := sameServer(t, ctx, 2)
	f := threeBlockFile(t)
	lost, reopened := make(chan struct{}), make(chan struct{})
	oldEnd := make(chan error, 1)
	first := &scriptedUploader{file: f, before: func(s *transport.Stream, block uint64) bool {
		if block != 1 {
			return true
		}
		close(lost)
		select {
		case <-reopened:
		case <-ctx.Done():
		}
		s.Close() // after answering the new stream (§12.5)
		_, err := protocol.ReadFrame(s)
		oldEnd <- err
		return false
	}}
	kept := &scriptedUploader{file: f}
	go incoming[0].ServeExchange(ctx, nil, first.serve)
	go incoming[1].ServeExchange(ctx, nil, func(ctx context.Context, s *transport.Stream, frame protocol.Frame) error {
		close(reopened)
		return kept.serve(ctx, s, frame)
	})
	d, _ := NewDownloader(checkpoint.File{}, false)
	d.lost = func(s *protocol.Session) <-chan struct{} {
		if s == dialed[0] {
			return lost
		}
		return nil
	}
	d.Moved = func(context.Context, *protocol.Session) (*protocol.Session, error) { return dialed[1], nil }
	var dst bytes.Buffer
	if err := d.Download(ctx, dialed[0], f.Root(), f.Size(), &dst); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dst.Bytes(), wholeFile(f)) {
		t.Fatal("moved download differs")
	}
	select {
	case err := <-oldEnd:
		if err != io.EOF {
			t.Fatal("old stream not closed in order by the downloader:", err)
		}
	case <-ctx.Done():
		t.Fatal("old stream never ended")
	}
}

// X33: two jobs wanting files from one uploader ask for them in turn: at
// most one file stream is open to it at a time (§12.5), and both complete.
func TestJobsAskOneUploaderInTurn(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	f1 := threeBlockFile(t)
	data := make([]byte, 2*filehash.BlockSize+7)
	for i := range data {
		data[i] = byte(i % 241)
	}
	f2 := sharedOf(t, data)
	files := map[filehash.Digest]*scriptedUploader{
		f1.Root(): {file: f1, before: func(*transport.Stream, uint64) bool { time.Sleep(20 * time.Millisecond); return true }},
		f2.Root(): {file: f2, before: func(*transport.Stream, uint64) bool { time.Sleep(20 * time.Millisecond); return true }},
	}
	var mu sync.Mutex
	open, most := 0, 0
	a, ai := sessionPair(t, ctx)
	go ai.Serve(ctx, nil, func(ctx context.Context, s *transport.Stream, frame protocol.Frame) error {
		req := new(wire.FileRequest)
		if err := frame.Decode(req); err != nil {
			return err
		}
		mu.Lock()
		open++
		most = max(most, open)
		mu.Unlock()
		defer func() {
			mu.Lock()
			open--
			mu.Unlock()
		}()
		return files[filehash.Digest(req.Root)].serve(ctx, s, frame)
	})
	d, _ := NewDownloader(checkpoint.File{}, false)
	errs := make(chan error, 2)
	for _, f := range []*SharedFile{f1, f2} {
		go func() {
			dst := &memStorage{b: make([]byte, f.Size())}
			err := d.Assemble(ctx, []*protocol.Session{a}, f.Root(), f.Size(), dst, nil)
			if err == nil && !bytes.Equal(dst.b, wholeFile(f)) {
				err = errors.New("assembled file differs")
			}
			errs <- err
		}()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if most != 1 {
		t.Fatal("file streams open to one uploader at once:", most)
	}
}

// X36: a place told to stay connected is remembered when its stream ends,
// so a later SlotOffer for it is taken, not DENIED (§12.5).
func TestConnectedPlaceRemembered(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	f := threeBlockFile(t)
	a, ai := sessionPair(t, ctx)
	go ai.ServeExchange(ctx, nil, func(ctx context.Context, s *transport.Stream, _ protocol.Frame) error {
		protocol.WriteFrame(s, &wire.FileStatus{Size: f.Size(), Have: []byte{}, Rank: proto.Uint32(3), Recheck: proto.Uint32(0)}, false)
		time.Sleep(100 * time.Millisecond)
		s.CancelWrite(0) // the connection to the place ends
		s.CancelRead(0)
		return nil
	})
	d, _ := NewDownloader(checkpoint.File{}, false)
	if err := d.Download(ctx, a, f.Root(), f.Size(), new(bytes.Buffer)); err == nil {
		t.Fatal("download ended without error")
	}
	d.mu.Lock()
	until, ok := d.places[uploadID{a.PeerNodeID(), f.Root()}]
	d.mu.Unlock()
	if !ok || time.Until(until) < 29*time.Minute {
		t.Fatal("connected place not remembered for 30 min", ok, until)
	}
}

// X40: a block failing under an unproven size (§12.3) drops the tentative
// hash values and stops using both its sender and the source of those
// values for the file, without a strike or BadBlock.
func TestUnprovenFailureSkipsValueSources(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	data := make([]byte, 16*filehash.BlockSize+1000)
	for i := range data {
		data[i] = byte(i % 239)
	}
	f := sharedOf(t, data)
	last := uint64(16)
	values := &scriptedUploader{file: f, before: func(s *transport.Stream, _ uint64) bool {
		protocol.WriteFrame(s, &wire.FileStatus{Have: []byte{0}}, false) // holds no piece now
		return false
	}}
	sender := &scriptedUploader{file: f,
		hash: func(s *transport.Stream, req *wire.HashRequest) bool {
			protocol.WriteFrame(s, &wire.Error{Code: wire.Error_NOT_FOUND}, false)
			return true
		},
		before: func(s *transport.Stream, block uint64) bool {
			if block != last {
				return true
			}
			bad := make([]byte, 1000)
			protocol.WriteFrame(s, &wire.Block{Offset: last * filehash.BlockSize, Size: uint32(len(bad))}, false)
			writeBlock(s, bad)
			return false
		}}
	a, ai := sessionPair(t, ctx)
	b, bi := sessionPair(t, ctx)
	go ai.ServeExchange(ctx, nil, values.serve)
	go bi.ServeExchange(ctx, nil, sender.serve)
	d, _ := NewDownloader(checkpoint.File{}, false)
	dst := &memStorage{b: make([]byte, f.Size())}
	err0 := d.Assemble(ctx, []*protocol.Session{a, b}, f.Root(), f.Size(), dst, nil)
	if err0 == nil {
		t.Fatal("assembled with a bad final block")
	}
	for _, s := range []*protocol.Session{a, b} {
		if d.allowed(uploadID{s.PeerNodeID(), f.Root()}, time.Now()) {
			t.Fatal("source still used under the unproven size:", err0)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, p := range d.records {
		if !p.skipOnly() {
			t.Fatal("unproven failure counted as a strike")
		}
	}
}

// N30 support: a source arriving while the job runs starts a worker like
// the initial ones; the job reads late sources until the channel closes.
func TestAssembleFromLateSource(t *testing.T) {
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
	go ai.ServeExchange(ctx, nil, refusing.serve)
	go bi.ServeExchange(ctx, nil, good.serve)
	late := make(chan *protocol.Session)
	go func() {
		defer close(late)
		time.Sleep(300 * time.Millisecond)
		for _, s := range []*protocol.Session{b, a} { // a repeat is ignored
			select {
			case late <- s:
			case <-ctx.Done():
				return
			}
		}
	}()
	d, _ := NewDownloader(checkpoint.File{}, false)
	dst := &memStorage{b: make([]byte, f.Size())}
	if err := d.AssembleFrom(ctx, []*protocol.Session{a}, late, f.Root(), f.Size(), dst, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dst.b, wholeFile(f)) {
		t.Fatal("assembled file differs")
	}
	dst = &memStorage{b: make([]byte, f.Size())}
	none := make(chan *protocol.Session)
	close(none)
	if err := d.AssembleFrom(ctx, nil, none, f.Root(), f.Size(), dst, nil); !errors.Is(err, ErrIncomplete) {
		t.Fatal("job without any source:", err)
	}
}
