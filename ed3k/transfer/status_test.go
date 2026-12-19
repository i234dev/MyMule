package transfer

import (
	"bytes"
	"context"
	"errors"
	"net"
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

func sessionPair(t *testing.T, ctx context.Context) (dialed, incoming *protocol.Session) {
	t.Helper()
	server, key := transferTransport(t)
	client, _ := transferTransport(t)
	listener, err := protocol.Listen(server, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	dialed, err = protocol.Dial(ctx, client, listener.Addr().(*net.UDPAddr), key.NodeID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	incoming, err = listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return dialed, incoming
}

func threeBlockFile(t *testing.T) *SharedFile {
	t.Helper()
	data := make([]byte, 2*filehash.BlockSize+49)
	for i := range data {
		data[i] = byte((i / 256) % 251)
	}
	f, err := IndexFile(bytes.NewReader(data), int64(len(data)), "f")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// scriptedUploader serves a file stream by hand. before runs before a
// requested block is sent and returns whether to send it.
type scriptedUploader struct {
	file     *SharedFile
	before   func(s *transport.Stream, block uint64) bool
	requests []*wire.FileRequest // later FileRequests, in order
	// hash, when set, may answer a HashRequest itself (returns true).
	hash func(s *transport.Stream, req *wire.HashRequest) bool
	// afterDone runs on FileRequest{done}, before the stream closes.
	afterDone func(s *transport.Stream)
	mu        sync.Mutex
	hashes    []uint32 // counts asked
	blocks    []uint64 // blocks asked, in order
}

func (u *scriptedUploader) serve(ctx context.Context, s *transport.Stream, _ protocol.Frame) error {
	deadline, _ := ctx.Deadline()
	s.SetDeadline(deadline)
	status := &wire.FileStatus{Size: u.file.Size(), Have: []byte{}, Rank: proto.Uint32(0), Recheck: proto.Uint32(0)}
	if err := protocol.WriteFrame(s, status, false); err != nil {
		return err
	}
	for {
		frame, err := protocol.ReadFrame(s)
		if err != nil {
			return err
		}
		switch frame.Type {
		case protocol.TypeHashRequest:
			req := new(wire.HashRequest)
			if err := frame.Decode(req); err != nil {
				return err
			}
			u.mu.Lock()
			u.hashes = append(u.hashes, req.Count)
			u.mu.Unlock()
			if u.hash != nil && u.hash(s, req) {
				continue
			}
			proof, err := u.file.tree.Proof(req.First, req.Count)
			if err != nil {
				return err
			}
			if err := protocol.WriteFrame(s, proof, false); err != nil {
				return err
			}
		case protocol.TypeBlockRequest:
			req := new(wire.BlockRequest)
			if err := frame.Decode(req); err != nil {
				return err
			}
			for i, off := range req.Offset {
				u.mu.Lock()
				u.blocks = append(u.blocks, off/filehash.BlockSize)
				u.mu.Unlock()
				if u.before != nil && !u.before(s, off/filehash.BlockSize) {
					continue
				}
				block := make([]byte, req.Length[i])
				u.file.reader.ReadAt(block, int64(off))
				if err := protocol.WriteFrame(s, &wire.Block{Offset: off, Size: uint32(len(block))}, false); err != nil {
					return err
				}
				if err := writeBlock(s, block); err != nil {
					return err
				}
			}
		case protocol.TypeFileRequest:
			req := new(wire.FileRequest)
			if err := frame.Decode(req); err != nil {
				return err
			}
			u.mu.Lock()
			u.requests = append(u.requests, req)
			u.mu.Unlock()
			if req.Done {
				if u.afterDone != nil {
					u.afterDone(s)
				}
				return s.Close()
			}
		default:
			return errors.New("unexpected frame")
		}
	}
}

func runScripted(t *testing.T, u *scriptedUploader) (*Downloader, *protocol.Session, []byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	dialed, incoming := sessionPair(t, ctx)
	served := make(chan error, 1)
	go func() { served <- incoming.ServeExchange(ctx, nil, u.serve) }()
	d, err := NewDownloader(checkpoint.File{}, false)
	if err != nil {
		t.Fatal(err)
	}
	var dst bytes.Buffer
	err = d.Download(ctx, dialed, u.file.Root(), u.file.Size(), &dst)
	cancel()
	<-served
	return d, dialed, dst.Bytes(), err
}

func wholeFile(f *SharedFile) []byte {
	b := make([]byte, f.Size())
	f.reader.ReadAt(b, 0)
	return b
}

func expectNoPenalty(t *testing.T, d *Downloader, s *protocol.Session, f *SharedFile) {
	t.Helper()
	if !d.allowed(uploadID{s.PeerNodeID(), f.Root()}, time.Now()) || len(d.records) != 0 {
		t.Fatal("a legitimate FileStatus cost the uploader a penalty")
	}
}

// X1: the 30-min ping while a Block is awaited gets an empty FileRequest and
// the transfer goes on.
func TestPingDuringBlockIsAnswered(t *testing.T) {
	u := &scriptedUploader{file: threeBlockFile(t)}
	u.before = func(s *transport.Stream, block uint64) bool {
		if block == 1 {
			protocol.WriteFrame(s, &wire.FileStatus{Ping: true}, false)
		}
		return true
	}
	d, s, got, err := runScripted(t, u)
	if err != nil || !bytes.Equal(got, wholeFile(u.file)) {
		t.Fatal(err)
	}
	if len(u.requests) != 2 || u.requests[0].Done || u.requests[0].Have != nil || !u.requests[1].Done {
		t.Fatal("ping not answered with an empty FileRequest", u.requests)
	}
	expectNoPenalty(t, d, s, u.file)
}

// X1: a slot taken away with recheck 0 voids the range, is answered with an
// empty FileRequest, and the block is asked again once the slot is back.
func TestSlotTakenWithRecheckZero(t *testing.T) {
	u := &scriptedUploader{file: threeBlockFile(t)}
	taken := false
	u.before = func(s *transport.Stream, block uint64) bool {
		if block != 1 || taken {
			return true
		}
		taken = true
		protocol.WriteFrame(s, &wire.FileStatus{Rank: proto.Uint32(2), Recheck: proto.Uint32(0)}, false)
		frame, err := protocol.ReadFrame(s)
		req := new(wire.FileRequest)
		if err != nil || frame.Decode(req) != nil || req.Done {
			t.Error("slot loss with recheck 0 not answered", err)
		}
		protocol.WriteFrame(s, &wire.FileStatus{Ping: true}, false) // queued: answered too
		frame, err = protocol.ReadFrame(s)
		if err != nil || frame.Decode(req) != nil {
			t.Error("ping while queued not answered", err)
		}
		protocol.WriteFrame(s, &wire.FileStatus{Rank: proto.Uint32(0)}, false)
		return false
	}
	d, s, got, err := runScripted(t, u)
	if err != nil || !bytes.Equal(got, wholeFile(u.file)) {
		t.Fatal(err)
	}
	expectNoPenalty(t, d, s, u.file)
}

// X1: a slot taken away with recheck above 0 ends the stream with Queued,
// unanswered and without a penalty.
func TestSlotTakenWithRecheck(t *testing.T) {
	u := &scriptedUploader{file: threeBlockFile(t)}
	u.before = func(s *transport.Stream, block uint64) bool {
		if block == 1 {
			protocol.WriteFrame(s, &wire.FileStatus{Rank: proto.Uint32(3), Recheck: proto.Uint32(2000)}, false)
			s.Close()
			return false
		}
		return true
	}
	d, s, _, err := runScripted(t, u)
	var q *Queued
	if !errors.As(err, &q) || q.Rank != 3 || q.Recheck != 2000*time.Second {
		t.Fatal(err)
	}
	if len(u.requests) != 0 {
		t.Fatal("slot loss with recheck answered")
	}
	expectNoPenalty(t, d, s, u.file)
}

// X1: a have update while a block is awaited updates the source's
// availability: still holding the piece, the block is awaited; without it,
// the range is void and this source cannot complete the file.
func TestHaveUpdateDuringBlock(t *testing.T) {
	u := &scriptedUploader{file: threeBlockFile(t)}
	u.before = func(s *transport.Stream, block uint64) bool {
		if block == 1 {
			protocol.WriteFrame(s, &wire.FileStatus{Have: []byte{1}}, false)
		}
		return true
	}
	d, s, got, err := runScripted(t, u)
	if err != nil || !bytes.Equal(got, wholeFile(u.file)) {
		t.Fatal(err)
	}
	expectNoPenalty(t, d, s, u.file)

	u = &scriptedUploader{file: threeBlockFile(t)}
	u.before = func(s *transport.Stream, block uint64) bool {
		if block == 1 {
			protocol.WriteFrame(s, &wire.FileStatus{Have: []byte{0}}, false)
			return false
		}
		return true
	}
	d, s, _, err = runScripted(t, u)
	if !errors.Is(err, ErrIncomplete) {
		t.Fatal(err)
	}
	expectNoPenalty(t, d, s, u.file)
}

// A Block where a HashAnswer is awaited is still a protocol fault.
func TestBlockInsteadOfHashesIsFault(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dialed, incoming := sessionPair(t, ctx)
	f := threeBlockFile(t)
	go incoming.ServeExchange(ctx, nil, func(ctx context.Context, s *transport.Stream, _ protocol.Frame) error {
		protocol.WriteFrame(s, &wire.FileStatus{Size: f.Size(), Have: []byte{}, Rank: proto.Uint32(0), Recheck: proto.Uint32(0)}, false)
		if _, err := protocol.ReadFrame(s); err != nil {
			return err
		}
		protocol.WriteFrame(s, &wire.Block{Offset: 0, Size: 1}, false)
		_, err := protocol.ReadFrame(s)
		return err
	})
	d, _ := NewDownloader(checkpoint.File{}, false)
	err := d.Download(ctx, dialed, f.Root(), f.Size(), new(bytes.Buffer))
	if !errors.Is(err, ErrBlockLayout) || d.allowed(uploadID{dialed.PeerNodeID(), f.Root()}, time.Now()) {
		t.Fatal(err)
	}
}

// §12.4: a BUSY saying a lower count fits is retried with half the count.
func TestHashBusyRetriedWithLowerCount(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dialed, incoming := sessionPair(t, ctx)
	f := threeBlockFile(t)
	var counts []uint32
	u := &scriptedUploader{file: f}
	go incoming.ServeExchange(ctx, nil, func(ctx context.Context, s *transport.Stream, first protocol.Frame) error {
		protocol.WriteFrame(s, &wire.FileStatus{Size: f.Size(), Have: []byte{}, Rank: proto.Uint32(0), Recheck: proto.Uint32(0)}, false)
		frame, err := protocol.ReadFrame(s)
		req := new(wire.HashRequest)
		if err != nil || frame.Decode(req) != nil {
			return err
		}
		counts = append(counts, req.Count)
		protocol.WriteFrame(s, &wire.Error{Code: wire.Error_BUSY}, false)
		frame, err = protocol.ReadFrame(s)
		if err != nil || frame.Decode(req) != nil {
			return err
		}
		counts = append(counts, req.Count)
		proof, _ := f.tree.Proof(req.First, req.Count)
		protocol.WriteFrame(s, proof, false)
		u.file = f
		return u.loop(s)
	})
	d, _ := NewDownloader(checkpoint.File{}, false)
	var dst bytes.Buffer
	if err := d.Download(ctx, dialed, f.Root(), f.Size(), &dst); err != nil || !bytes.Equal(dst.Bytes(), wholeFile(f)) {
		t.Fatal(err)
	}
	if len(counts) != 2 || counts[0] != 3 || counts[1] != 1 {
		t.Fatal(counts)
	}
}

// loop continues a scripted stream after its first FileStatus.
func (u *scriptedUploader) loop(s *transport.Stream) error {
	for {
		frame, err := protocol.ReadFrame(s)
		if err != nil {
			return err
		}
		switch frame.Type {
		case protocol.TypeHashRequest:
			req := new(wire.HashRequest)
			frame.Decode(req)
			proof, _ := u.file.tree.Proof(req.First, req.Count)
			protocol.WriteFrame(s, proof, false)
		case protocol.TypeBlockRequest:
			req := new(wire.BlockRequest)
			frame.Decode(req)
			for i, off := range req.Offset {
				block := make([]byte, req.Length[i])
				u.file.reader.ReadAt(block, int64(off))
				protocol.WriteFrame(s, &wire.Block{Offset: off, Size: uint32(len(block))}, false)
				writeBlock(s, block)
			}
		case protocol.TypeFileRequest:
			req := new(wire.FileRequest)
			frame.Decode(req)
			if req.Done {
				return s.Close()
			}
		}
	}
}
