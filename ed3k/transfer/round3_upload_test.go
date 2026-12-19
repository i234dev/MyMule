package transfer

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

type slowReader struct{ r io.ReaderAt }

func (s slowReader) ReadAt(p []byte, off int64) (int, error) {
	time.Sleep(400 * time.Millisecond)
	return s.r.ReadAt(p, off)
}

// X30: a range is outstanding until its Block is sent (§12.2), so a slot
// whose last block takes longer than the 30 s to read and send keeps the
// slot while the downloader asks the next block at once.
func TestSlowBlockKeepsSlot(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	data := bytes.Repeat([]byte{7}, 3*filehash.BlockSize)
	f0 := sharedOf(t, data)
	f := &SharedFile{reader: slowReader{bytes.NewReader(data)}, tree: f0.tree, name: "x"}
	u := NewUploader(1, false)
	u.slotIdle = 200 * time.Millisecond
	u.Share(f)
	s, _ := grantedStream(t, ctx, u, f)
	for i := uint64(0); i < 3; i++ {
		protocol.WriteFrame(s, &wire.BlockRequest{Offset: []uint64{i * filehash.BlockSize}, Length: []uint32{filehash.BlockSize}}, false)
		frame, err := protocol.ReadFrame(s)
		if err != nil {
			t.Fatal(err)
		}
		if frame.Type != protocol.TypeBlock {
			st := new(wire.FileStatus)
			frame.Decode(st)
			t.Fatalf("block %d: got type %v (rank %d recheck %d) instead of a Block", i, frame.Type, st.GetRank(), st.GetRecheck())
		}
		buf := make([]byte, filehash.BlockSize)
		if _, err := io.ReadFull(s, buf); err != nil {
			t.Fatal(err)
		}
	}
}

// X32: RunOffers skips an entry whose file has no readable piece and offers
// the next one; that downloader's FileRequest then gets the slot, not rank
// 2. turnOver doesn't count the skipped entry either: one shared predicate.
func TestOfferedEntryBehindUnreadable(t *testing.T) {
	u := NewUploader(1, false)
	f0 := threeBlockFile(t)
	f1 := sharedOf(t, make([]byte, 3*filehash.BlockSize+5))
	u.Share(f0)
	u.Share(f1)
	f0.mark(0, false) // its only piece failed its last read
	if f0.readable() {
		t.Fatal("setup")
	}
	later := time.Now().Add(time.Hour)
	ip := netip.MustParseAddr("192.0.2.1")
	u.waiting = []waitingUpload{
		{id: uploadID{nodeID{1}, f0.Root()}, expires: later, address: ip, endpoint: netip.AddrPortFrom(ip, 1)},
		{id: uploadID{nodeID{2}, f1.Root()}, expires: later, address: netip.MustParseAddr("192.0.2.2"), endpoint: netip.MustParseAddrPort("192.0.2.2:1")},
	}
	u.waiting = u.waiting[:1]
	if u.turnOver(2*time.Hour, 0) {
		t.Fatal("turnOver counts an entry without a readable piece")
	}
	u.waiting = append(u.waiting, waitingUpload{id: uploadID{nodeID{2}, f1.Root()}, expires: later, address: netip.MustParseAddr("192.0.2.2"), endpoint: netip.MustParseAddrPort("192.0.2.2:1")})
	_, rank, code := u.assign(uploadID{nodeID{2}, f1.Root()}, netip.MustParseAddr("192.0.2.2"), time.Now())
	if rank != 0 || code != wire.Error_UNKNOWN {
		t.Fatalf("offered entry answered rank %d (code %v), not the slot", rank, code)
	}
}

// waitFor polls cond under u.mu until it holds or the test context ends.
func waitFor(t *testing.T, ctx context.Context, u *Uploader, what string, cond func() bool) {
	t.Helper()
	for {
		u.mu.Lock()
		ok := cond()
		u.mu.Unlock()
		if ok {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting:", what)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// X37: FileRequest{done} on a fresh stream releases a slot on hold at once,
// and a slot whose last have shows the complete file ends without a hold
// (§12.5).
func TestDoneAndCompleteHaveEndHold(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	f := threeBlockFile(t)
	root := f.Root()

	u := NewUploader(1, false)
	u.Share(f)
	s, dialed := grantedStream(t, ctx, u, f)
	s.Close()
	waitFor(t, ctx, u, "hold", func() bool {
		for _, o := range u.owners {
			return o.hold != nil
		}
		return false
	})
	done, err := dialed.OpenFile(ctx, &wire.FileRequest{Root: root[:], Done: true})
	if err != nil {
		t.Fatal(err)
	}
	defer done.CancelRead(0)
	waitFor(t, ctx, u, "slot released by done", func() bool { return len(u.active) == 0 && len(u.owners) == 0 })

	u = NewUploader(1, false)
	u.Share(f)
	s, _ = grantedStream(t, ctx, u, f)
	protocol.WriteFrame(s, &wire.FileRequest{Have: []byte{0x01}}, false)
	s.Close()
	waitFor(t, ctx, u, "slot released without hold", func() bool { return len(u.active) == 0 && len(u.owners) == 0 })
}

// X39: when the FileStatus granting a slot from the queue cannot be
// written, the downloader keeps its queue place.
func TestFailedGrantKeepsPlace(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	f := threeBlockFile(t)
	u := NewUploader(1, false)
	u.Share(f)
	dialed, incoming := sessionPair(t, ctx)
	peer := incoming.PeerNodeID()
	ep, err := endpoint.UDP(incoming.RemoteAddr())
	if err != nil {
		t.Fatal(err)
	}
	other := waitingUpload{id: uploadID{nodeID{9}, f.Root()}, address: netip.MustParseAddr("192.0.2.9"), expires: time.Now().Add(time.Hour), skip: true}
	place := waitingUpload{id: uploadID{peer, f.Root()}, address: ep.Addr(), expires: time.Now().Add(time.Hour)}
	u.waiting = []waitingUpload{other, place}
	attached := make(chan error, 1)
	go incoming.ServeExchange(ctx, nil, func(ctx context.Context, s *transport.Stream, _ protocol.Frame) error {
		s.Close() // the grant cannot be written
		_, _, err := u.attach(&owner{id: place.id, stream: s, session: incoming}, ep, true, 0)
		attached <- err
		return err
	})
	root := f.Root()
	if _, err := dialed.OpenFile(ctx, &wire.FileRequest{Root: root[:]}); err != nil {
		t.Fatal(err)
	}
	if err := <-attached; err == nil {
		t.Fatal("grant written on a closed stream")
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.waiting) != 2 || u.waiting[1].id != place.id || len(u.active) != 0 {
		t.Fatal("queue place lost with the failed grant", u.waiting, u.active)
	}
}
