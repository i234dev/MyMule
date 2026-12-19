package transfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

// X18: a FileStatus crossing FileRequest{done} doesn't fail a verified
// download.
// X19: NOT_FOUND and a BUSY with retry_after for a HashRequest lower the
// count; the source isn't dropped (§12.4).
// sameServer dials one uploader twice, from two clients.
// memStorage is a Storage in memory.
// X19: in a job, a source refusing every value keeps its stream and gets
// FileRequest{done}, never a reset; the values and blocks come from another
// source.
// T11: a file stream whose connection is superseded moves to the kept
// connection at once, as a brief FileRequest for the same file, and goes on
// with the next block.
// grantedStream opens a file stream to u and reads the FileStatus granting
// the slot.
func grantedStream(t *testing.T, ctx context.Context, u *Uploader, f *SharedFile) (*transport.Stream, *protocol.Session) {
	t.Helper()
	dialed, incoming := sessionPair(t, ctx)
	go incoming.Serve(ctx, nil, u.Handler(incoming))
	root := f.Root()
	s, err := dialed.OpenFile(ctx, &wire.FileRequest{Root: root[:]})
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	s.SetDeadline(deadline)
	status := new(wire.FileStatus)
	if err := readMessage(s, status); err != nil || status.GetRank() != 0 {
		t.Fatal("no slot", err)
	}
	return s, dialed
}

// X17: a HashAnswer restarts the 30 s without an outstanding range (§12.5).
func TestHashAnswerRestartsSlotIdle(t *testing.T) {
	old := slotIdle
	slotIdle = 600 * time.Millisecond
	defer func() { slotIdle = old }()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	f := threeBlockFile(t)
	u := NewUploader(1, false)
	u.Share(f)
	s, _ := grantedStream(t, ctx, u, f)
	time.Sleep(400 * time.Millisecond)
	protocol.WriteFrame(s, &wire.HashRequest{First: 0, Count: 3}, false)
	if err := readMessage(s, new(wire.HashAnswer)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	protocol.WriteFrame(s, &wire.BlockRequest{Offset: []uint64{0}, Length: []uint32{filehash.BlockSize}}, false)
	frame, err := protocol.ReadFrame(s)
	if err != nil || frame.Type != protocol.TypeBlock {
		t.Fatal("slot taken away right after a HashAnswer", err, frame.Type)
	}
}

// fakeTree stands for a file of 32,000 blocks with incompressible values.
type fakeTree struct{ cvs []byte }

func (fakeTree) Root() filehash.Digest            { return filehash.Digest{0xf1} }
func (fakeTree) Size() uint64                     { return filehash.MaxHashCount * filehash.BlockSize }
func (fakeTree) VerifyBlock(uint64, []byte) error { return filehash.ErrBlock }
func (t fakeTree) Proof(first uint64, count uint32) (*wire.HashAnswer, error) {
	return &wire.HashAnswer{Cvs: t.cvs[:32*int(count)]}, nil
}

// X16: a HashAnswer the downloader takes slowly but steadily is not given up
// after a fixed time; one it stops taking is, after the stall time (§12.4).
func TestHashAnswerPacedByProgress(t *testing.T) {
	oldStall := answerStall
	answerStall = 300 * time.Millisecond
	defer func() { answerStall = oldStall }()
	cvs := make([]byte, 32*filehash.MaxHashCount)
	rand.Read(cvs)
	f := &SharedFile{tree: fakeTree{cvs}}
	for _, steady := range []bool{true, false} {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		dialed, incoming := sessionPair(t, ctx)
		u := NewUploader(1, false)
		result := make(chan error, 1)
		var took time.Duration
		go incoming.ServeExchange(ctx, nil, func(ctx context.Context, s *transport.Stream, _ protocol.Frame) error {
			frame, err := protocol.ReadFrame(s)
			if err != nil {
				result <- err
				return err
			}
			start := time.Now()
			_, answered, err := u.sendProof(s, frame, f, uploadID{}, netip.MustParseAddr("192.0.2.1"), false)
			took = time.Since(start)
			if err == nil && !answered {
				err = errors.New("not answered")
			}
			result <- err
			return err
		})
		s, err := dialed.OpenFile(ctx, &wire.FileRequest{Root: make([]byte, 32)})
		if err != nil {
			t.Fatal(err)
		}
		protocol.WriteFrame(s, &wire.HashRequest{First: 0, Count: filehash.MaxHashCount}, false)
		if steady {
			// At most 100 KiB every 150 ms: longer than the stall time in
			// all, never without progress for that long.
			buf := make([]byte, 100<<10)
			for len(result) == 0 {
				s.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := s.Read(buf); err != nil {
					break
				}
				time.Sleep(150 * time.Millisecond)
			}
		}
		select {
		case err := <-result:
			if steady && (err != nil || took < answerStall) {
				t.Fatal("steady reader: answer given up", err, took)
			}
			if !steady && err == nil {
				t.Fatal("answer kept although the downloader took nothing")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("no outcome")
		}
		cancel()
	}
}

// X20: a slot holder losing its slot stays queued even when the queue or
// its address is at the bounds for new entries.
func TestRequeueAtLimitsKeepsEntry(t *testing.T) {
	u := NewUploader(1, false)
	ep := netip.MustParseAddrPort("192.0.2.7:4000")
	for i := range maxWaiting {
		u.waiting = append(u.waiting, waitingUpload{id: uploadID{peer: nodeID{byte(i), byte(i >> 8), 1}}, address: ep.Addr(), expires: time.Now().Add(time.Hour)})
	}
	o := &owner{id: uploadID{peer: nodeID{0xee}}}
	u.owners[o.id.peer] = o
	rank, ok := u.requeue(o, ep, time.Now().Add(time.Hour), true)
	if !ok || rank != maxWaiting+1 || len(u.waiting) != maxWaiting+1 {
		t.Fatal("entry lost at the limits", ok, rank)
	}
	if again, ok := u.requeue(o, ep, time.Now().Add(time.Hour), true); !ok || again != rank || len(u.waiting) != maxWaiting+1 {
		t.Fatal("second requeue not the same entry", again, ok)
	}
}

// X23: entries skipped after their turn or offered no more after two failed
// offers don't end a turn.
func TestTurnOverCountsOnlyServableEntries(t *testing.T) {
	u := NewUploader(1, false)
	f := threeBlockFile(t)
	u.Share(f)
	later := time.Now().Add(time.Hour)
	u.waiting = []waitingUpload{
		{id: uploadID{nodeID{1}, f.Root()}, skip: true, expires: later},
		{id: uploadID{nodeID{2}, f.Root()}, failures: 2, expires: later},
	}
	if u.turnOver(2*time.Hour, 1<<30) {
		t.Fatal("turn ended for nobody reachable")
	}
	u.waiting = append(u.waiting, waitingUpload{id: uploadID{nodeID{3}, f.Root()}, expires: later})
	if !u.turnOver(2*time.Hour, 1<<30) {
		t.Fatal("turn kept although somebody waits")
	}
}

// X26: a switch whose FileStatus can't be sent uses none of the 30 min
// budget and leaves the entry with its file.
func TestFailedSwitchKeepsBudget(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dialed, _ := sessionPair(t, ctx)
	a, b := threeBlockFile(t), sharedOf(t, []byte("other"))
	u := NewUploader(1, false)
	u.Share(a)
	u.Share(b)
	u.active[nodeID{77}] = true
	peer := dialed.PeerNodeID()
	u.waiting = []waitingUpload{{id: uploadID{peer, a.Root()}, address: netip.MustParseAddr("127.0.0.1"), expires: time.Now().Add(time.Hour)}}
	s, err := dialed.OpenFile(ctx, &wire.FileRequest{Root: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	s.Close() // the FileStatus can't be written
	o := &owner{id: uploadID{peer, b.Root()}, stream: s, session: dialed}
	if _, _, err := u.attach(o, netip.MustParseAddrPort("127.0.0.1:1"), true, 0); err == nil {
		t.Fatal("FileStatus written on a closed stream")
	}
	if w := u.waiting[0]; w.id.root != a.Root() || !w.switched.IsZero() {
		t.Fatal("failed switch changed the entry", w.switched)
	}
}

func sharedOf(t *testing.T, data []byte) *SharedFile {
	t.Helper()
	f, err := IndexFile(bytes.NewReader(data), int64(len(data)), "x")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// X27: a slot holder whose BlockRequest is MALFORMED keeps its entry 30 min,
// at the end and skipped while others wait.
func TestMalformedRequestRequeuedSkipped(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	f := threeBlockFile(t)
	u := NewUploader(1, false)
	u.Share(f)
	s, _ := grantedStream(t, ctx, u, f)
	protocol.WriteFrame(s, &wire.BlockRequest{Offset: []uint64{1}, Length: []uint32{1}}, false)
	var remote *protocol.RemoteError
	if err := readMessage(s, new(wire.Block)); !errors.As(err, &remote) || remote.Code != wire.Error_MALFORMED {
		t.Fatal(err)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.waiting) != 1 || !u.waiting[0].skip {
		t.Fatal("entry not requeued skipped", u.waiting)
	}
}

// X24: the 30-min ping carries the rank when it changed.
func TestPingCarriesChangedRank(t *testing.T) {
	old := pingInterval
	pingInterval = 300 * time.Millisecond
	defer func() { pingInterval = old }()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	f := threeBlockFile(t)
	u := NewUploader(1, false)
	u.Share(f)
	u.active[nodeID{77}] = true
	u.waiting = []waitingUpload{{id: uploadID{nodeID{1}, f.Root()}, address: netip.MustParseAddr("192.0.2.1"), expires: time.Now().Add(time.Hour)}}
	dialed, incoming := sessionPair(t, ctx)
	go incoming.Serve(ctx, nil, u.Handler(incoming))
	root := f.Root()
	s, err := dialed.OpenFile(ctx, &wire.FileRequest{Root: root[:]})
	if err != nil {
		t.Fatal(err)
	}
	s.SetDeadline(time.Now().Add(5 * time.Second))
	status := new(wire.FileStatus)
	if err := readMessage(s, status); err != nil || status.GetRank() != 2 {
		t.Fatal("not queued at 2", err, status.GetRank())
	}
	u.mu.Lock()
	u.waiting = u.waiting[1:]
	u.notify()
	u.mu.Unlock()
	ping := new(wire.FileStatus)
	if err := readMessage(s, ping); err != nil || !ping.Ping || ping.Rank == nil || *ping.Rank != 1 {
		t.Fatal("ping without the changed rank", err, ping)
	}
	protocol.WriteFrame(s, &wire.FileRequest{}, false)
	if err := readMessage(s, ping); err != nil || !ping.Ping || ping.Rank != nil {
		t.Fatal("unchanged rank sent again", err, ping)
	}
}

type flakyReader struct {
	io.ReaderAt
	mu    sync.Mutex
	fails int
}

func (r *flakyReader) ReadAt(p []byte, off int64) (int, error) {
	r.mu.Lock()
	fail := r.fails > 0
	r.fails--
	r.mu.Unlock()
	if fail {
		return 0, os.ErrInvalid
	}
	return r.ReaderAt.ReadAt(p, off)
}

// X21: a piece cleared after a read error is set again once a later read
// succeeds; one cleared because too many reads hung, once they end
// (§12.2). X25: while no piece of a file reads, it gets no SlotOffer.
func TestUnreadablePiecesSetAgain(t *testing.T) {
	oldTimeout := diskTimeout
	diskTimeout = 20 * time.Millisecond
	defer func() { diskTimeout = oldTimeout }()
	data := bytes.Repeat([]byte{5}, filehash.PieceSize+1)
	f := sharedOf(t, data)
	flaky := &flakyReader{ReaderAt: bytes.NewReader(data), fails: 1}
	f.reader = flaky
	reads := &disk{restored: make(chan uint64, 4)}
	if _, ok := readVerified(f, blockRange{filehash.PieceSize, 1}, reads); ok {
		t.Fatal("failed read served")
	}
	if f.readable() == false {
		t.Fatal("one bad piece of two made the file unreadable")
	}
	reads.retry(f)
	select {
	case piece := <-reads.restored:
		if piece != 1 {
			t.Fatal(piece)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("piece not set again after a read error")
	}

	stuck := stuckReader{bytes.NewReader(data), make(chan struct{})}
	f.reader = stuck
	reads = &disk{restored: make(chan uint64, 4)}
	for range maxHungReads {
		readVerified(f, blockRange{0, filehash.BlockSize}, reads)
	}
	if _, ok := readVerified(f, blockRange{filehash.PieceSize, 1}, reads); ok {
		t.Fatal("read beyond the hung limit")
	}
	if f.readable() {
		t.Fatal("file with every piece unreadable still readable")
	}
	u := NewUploader(1, false)
	u.Share(f)
	u.waiting = []waitingUpload{{id: uploadID{nodeID{1}, f.Root()}, endpoint: netip.MustParseAddrPort("192.0.2.1:5"), expires: time.Now().Add(time.Hour)}}
	dialed := make(chan struct{}, 4)
	offers, stop := context.WithCancel(t.Context())
	defer stop()
	go u.RunOffers(offers, func(context.Context, nodeID, netip.AddrPort, []byte, []byte) (*protocol.Session, error) {
		dialed <- struct{}{}
		return nil, errors.New("unreachable")
	})
	select {
	case <-dialed:
		t.Fatal("offer for a file with no readable piece")
	case <-time.After(200 * time.Millisecond):
	}
	close(stuck.release)
	got := map[uint64]bool{}
	for deadline := time.After(5 * time.Second); !got[1]; {
		reads.retry(f)
		select {
		case piece := <-reads.restored:
			got[piece] = true
		case <-deadline:
			t.Fatal("piece cleared at the hung limit not set again", got)
		case <-time.After(20 * time.Millisecond):
		}
	}
	if !f.readable() {
		t.Fatal("readable again, still marked")
	}
	u.mu.Lock()
	u.notify()
	u.mu.Unlock()
	select {
	case <-dialed:
	case <-time.After(5 * time.Second):
		t.Fatal("no offer once readable")
	}
}
