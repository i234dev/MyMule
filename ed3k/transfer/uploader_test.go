package transfer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/identity"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// X2: a queued downloader kept connected for over an hour keeps its place
// for 30 min after its connection ends.
func TestConnectedEntryKeptAfterDisconnect(t *testing.T) {
	u := NewUploader(1, false)
	f, _ := IndexFile(bytes.NewReader([]byte("x")), 1, "x")
	u.Share(f)
	u.active[nodeID{9}] = true
	id := uploadID{peer: nodeID{1}, root: f.Root()}
	start := time.Now().Add(-2 * time.Hour)
	host := netip.MustParseAddr("8.8.8.8")
	if _, rank, code := u.assign(id, host, start); rank != 1 || code != 0 {
		t.Fatal(rank, code)
	}
	o := &owner{id: id}
	u.owners[id.peer] = o
	u.detach(o, false)
	u.mu.Lock()
	u.pruneLocked(time.Now().Add(20 * time.Minute))
	kept := len(u.waiting) == 1
	u.pruneLocked(time.Now().Add(31 * time.Minute))
	gone := len(u.waiting) == 0
	u.mu.Unlock()
	if !kept || !gone {
		t.Fatal("entry not kept 30 min after its connection ended", kept, gone)
	}
}

// X4: a peer queued at our uploader, connected or not, prefers ed3k.
func TestUploaderHoldsQueuedPeer(t *testing.T) {
	key, _ := identity.GenerateNodeKey()
	peer := key.NodeID()
	user := identity.ED2KUserHash(peer)
	u := NewUploader(1, false)
	if u.Holds(user) {
		t.Fatal("empty uploader holds a peer")
	}
	u.waiting = append(u.waiting, waitingUpload{id: uploadID{peer: peer}, expires: time.Now().Add(time.Minute)})
	if !u.Holds(user) {
		t.Fatal("disconnected queued peer not matched")
	}
	u.waiting[0].expires = time.Now().Add(-time.Second)
	if u.Holds(user) {
		t.Fatal("lapsed entry matched")
	}
	u.active[peer] = true
	if !u.Holds(user) {
		t.Fatal("slot holder not matched")
	}
}

// X5: a block still outstanding from an earlier BlockRequest named again is
// MALFORMED: ranges are counted across requests.
func TestOutstandingCountedAcrossRequests(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dialed, incoming := sessionPair(t, ctx)
	data := bytes.Repeat([]byte{3}, 16*filehash.BlockSize)
	f, err := IndexFile(bytes.NewReader(data), int64(len(data)), "f")
	if err != nil {
		t.Fatal(err)
	}
	u := NewUploader(1, false)
	u.Share(f)
	go incoming.ServeExchange(ctx, nil, u.Handler(incoming))
	root := f.Root()
	s, err := dialed.OpenFile(ctx, &wire.FileRequest{Root: root[:]})
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	s.SetDeadline(deadline)
	if err := readMessage(s, new(wire.FileStatus)); err != nil {
		t.Fatal(err)
	}
	all := &wire.BlockRequest{}
	for i := range uint64(16) {
		all.Offset = append(all.Offset, i*filehash.BlockSize)
		all.Length = append(all.Length, filehash.BlockSize)
	}
	protocol.WriteFrame(s, all, false)
	protocol.WriteFrame(s, &wire.BlockRequest{Offset: []uint64{15 * filehash.BlockSize}, Length: []uint32{filehash.BlockSize}}, false)
	for blocks := 0; ; blocks++ {
		frame, err := protocol.ReadFrame(s)
		if err != nil {
			t.Fatal(err)
		}
		if frame.Type == protocol.TypeError {
			remote := new(wire.Error)
			if frame.Decode(remote) != nil || remote.Code != wire.Error_MALFORMED || blocks == 16 {
				t.Fatal(remote, blocks)
			}
			return
		}
		b := new(wire.Block)
		if frame.Decode(b) != nil {
			t.Fatal("unexpected frame", frame.Type)
		}
		io.CopyN(io.Discard, s, int64(b.Size))
	}
}

type stuckReader struct {
	io.ReaderAt
	release chan struct{}
}

func (r stuckReader) ReadAt(p []byte, off int64) (int, error) {
	<-r.release
	return r.ReaderAt.ReadAt(p, off)
}

// X6: a read not done within the hung-disk timeout is unreadable, and its
// piece is offered again once the read completes with good data.
func TestHungDiskReadRestoresPiece(t *testing.T) {
	old := diskTimeout
	diskTimeout = 20 * time.Millisecond
	defer func() { diskTimeout = old }()
	data := bytes.Repeat([]byte{5}, filehash.PieceSize+1)
	f, err := IndexFile(bytes.NewReader(data), int64(len(data)), "f")
	if err != nil {
		t.Fatal(err)
	}
	r := stuckReader{bytes.NewReader(data), make(chan struct{})}
	f.reader = r
	reads := &disk{restored: make(chan uint64, 1)}
	if _, ok := readVerified(f, blockRange{filehash.PieceSize, 1}, reads); ok || reads.hung.Load() != 1 {
		t.Fatal("hung read served")
	}
	close(r.release)
	select {
	case piece := <-reads.restored:
		if piece != 1 {
			t.Fatal(piece)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("readable piece not set again")
	}
	if b, ok := readVerified(f, blockRange{0, filehash.BlockSize}, reads); !ok || len(b) != filehash.BlockSize {
		t.Fatal("good read refused")
	}
}

// X7: sources are peers seen for the file in the last hour, never the
// asker, at most want_sources, at most once per 10 min.
func TestSourceExchange(t *testing.T) {
	u := NewUploader(1, false)
	root := filehash.Digest{1}
	now := time.Now()
	u.sources = map[filehash.Digest]map[nodeID]sourceRecord{root: {
		{1}: {peer: &wire.Peer{Id: []byte{1}}, at: now},
		{2}: {peer: &wire.Peer{Id: []byte{2}}, at: now},
		{3}: {peer: &wire.Peer{Id: []byte{3}}, at: now.Add(-2 * time.Hour)},
		{4}: {peer: &wire.Peer{Id: []byte{4}}, at: now},
	}}
	asker := uploadID{peer: nodeID{1}, root: root}
	got, _ := u.pickSourcesLocked(asker, 50, now)
	if len(got) != 2 {
		t.Fatal(got)
	}
	for _, p := range got {
		if p.Id[0] == 1 || p.Id[0] == 3 {
			t.Fatal("asker or stale source sent", p.Id)
		}
	}
	if _, ok := u.pickSourcesLocked(asker, 50, now.Add(9*time.Minute)); ok {
		t.Fatal("sources sent twice within 10 min")
	}
	if got, _ := u.pickSourcesLocked(asker, 1, now.Add(10*time.Minute)); len(got) != 1 {
		t.Fatal("want_sources not respected", got)
	}
}

// X8: a downloader skipped after its turn is offered a slot that stays free.
// X9: the default slot count is 2.
func TestSkippedEntryOfferedFreeSlot(t *testing.T) {
	if NewUploader(0, false).slots != 2 {
		t.Fatal("default slots below 2")
	}
	u := NewUploader(1, false)
	f := threeBlockFile(t)
	u.Share(f)
	u.waiting = []waitingUpload{{id: uploadID{peer: nodeID{1}, root: f.Root()}, skip: true, endpoint: netip.MustParseAddrPort("192.0.2.1:5"), expires: time.Now().Add(time.Hour)}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dialed := make(chan nodeID, 1)
	go u.RunOffers(ctx, func(_ context.Context, peer nodeID, _ netip.AddrPort, _, _ []byte) (*protocol.Session, error) {
		dialed <- peer
		return nil, errors.New("unreachable")
	})
	select {
	case peer := <-dialed:
		if peer != (nodeID{1}) {
			t.Fatal(peer)
		}
	case <-ctx.Done():
		t.Fatal("free slot not offered to the skipped entry")
	}
}

// X12: values not held are refused before the budget is charged. While
// queued, more than 1,024 values are BUSY without closing the stream.
func TestHashLimitsOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dialed, incoming := sessionPair(t, ctx)
	data := bytes.Repeat([]byte{7}, 2*filehash.PieceSize)
	tree, err := filehash.Build(bytes.NewReader(data), uint64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	piece, _ := tree.Proof(16, 16)
	partial, err := PartialFromProofs(bytes.NewReader(data), tree.Root(), uint64(len(data)), "p", map[uint64]*wire.HashAnswer{1: piece})
	if err != nil {
		t.Fatal(err)
	}
	u := NewUploader(1, false)
	u.Share(partial)
	go incoming.Serve(ctx, nil, u.Handler(incoming))
	proot := partial.Root()
	s, err := dialed.OpenFile(ctx, &wire.FileRequest{Root: proot[:]})
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	s.SetDeadline(deadline)
	if err := readMessage(s, new(wire.FileStatus)); err != nil {
		t.Fatal(err)
	}
	// The budget is 2 n = 64 values; 8 refused requests of 16 would spend it.
	for range 8 {
		protocol.WriteFrame(s, &wire.HashRequest{First: 0, Count: 16}, false)
		var remote *protocol.RemoteError
		if err := readMessage(s, new(wire.HashAnswer)); !errors.As(err, &remote) || remote.Code != wire.Error_NOT_FOUND {
			t.Fatal(err)
		}
	}
	protocol.WriteFrame(s, &wire.HashRequest{First: 16, Count: 16}, false)
	if err := readMessage(s, new(wire.HashAnswer)); err != nil {
		t.Fatal("NOT_FOUND answers were charged", err)
	}
	protocol.WriteFrame(s, &wire.FileRequest{Done: true}, false)
	s.Close()

	f := &SharedFile{reader: bytes.NewReader(nil), tree: bigTree{}}
	u.Share(f)
	for {
		u.mu.Lock()
		released := len(u.owners) == 0 && len(u.active) == 0
		if released {
			u.active[nodeID{99}] = true
		}
		u.mu.Unlock()
		if released {
			break
		}
		time.Sleep(time.Millisecond)
	}
	broot := f.Root()
	s, err = dialed.OpenFile(ctx, &wire.FileRequest{Root: broot[:]})
	if err != nil {
		t.Fatal(err)
	}
	s.SetDeadline(deadline)
	status := new(wire.FileStatus)
	if err := readMessage(s, status); err != nil || status.GetRank() == 0 {
		t.Fatal("not queued", err, status)
	}
	protocol.WriteFrame(s, &wire.HashRequest{First: 0, Count: 1025}, false)
	var remote *protocol.RemoteError
	if err := readMessage(s, new(wire.HashAnswer)); !errors.As(err, &remote) || remote.Code != wire.Error_BUSY || remote.RetryAfter != 0 {
		t.Fatal(err)
	}
	protocol.WriteFrame(s, &wire.HashRequest{First: 0, Count: 1024}, false)
	answer := new(wire.HashAnswer)
	if err := readMessage(s, answer); err != nil || len(answer.Cvs) != 1024*32 {
		t.Fatal("stream closed after a queued BUSY", err)
	}
}

// §12.4: a budget BUSY carries retry_after.
func TestHashBudgetRetryAfter(t *testing.T) {
	var b hashBudget
	now := time.Now()
	id := uploadID{peer: nodeID{1}}
	ip := netip.MustParseAddr("8.8.8.8")
	if ok, _ := b.charge(id, ip, 10, 20, false, now); !ok {
		t.Fatal("first request refused")
	}
	ok, retry := b.charge(id, ip, 10, 1, false, now.Add(time.Hour))
	if ok || retry != 23*3600 {
		t.Fatal(ok, retry)
	}
}

// bigTree stands for a file of 1,100 blocks without hashing 275 MiB.
type bigTree struct{}

func (bigTree) Root() filehash.Digest { return filehash.Digest{0xb1} }

func (bigTree) Size() uint64 { return 1100 * filehash.BlockSize }

func (bigTree) Proof(first uint64, count uint32) (*wire.HashAnswer, error) {
	return &wire.HashAnswer{Cvs: make([]byte, 32*int(count))}, nil
}

func (bigTree) VerifyBlock(uint64, []byte) error { return filehash.ErrBlock }
