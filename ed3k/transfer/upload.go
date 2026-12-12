package transfer

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/filehash"
	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

const (
	maxRanges  = 16
	maxWaiting = 256
)

type uploadID struct {
	peer [identity.NodeIDSize]byte
	root filehash.Digest
}

type waitingUpload struct {
	id      uploadID
	address netip.Addr
	last    time.Time
}

// Uploader serves locally indexed complete files and bounds concurrent uploads.
type Uploader struct {
	mu      sync.Mutex
	files   map[filehash.Digest]*SharedFile
	active  map[[identity.NodeIDSize]byte]bool
	waiting []waitingUpload
	slots   int
	named   bool
	hashes  hashBudget
}

func NewUploader(slots int, named bool) *Uploader {
	return &Uploader{files: make(map[filehash.Digest]*SharedFile), active: make(map[[identity.NodeIDSize]byte]bool), slots: max(slots, 1), named: named}
}

func (u *Uploader) Share(file *SharedFile) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.files[file.Root()] = file
}

func (u *Uploader) Unshare(root filehash.Digest) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.files, root)
	u.waiting = slices.DeleteFunc(u.waiting, func(entry waitingUpload) bool { return entry.id.root == root })
}

func (u *Uploader) assign(id uploadID, address netip.Addr, now time.Time) (*SharedFile, uint32, wire.Error_Code) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.waiting = slices.DeleteFunc(u.waiting, func(entry waitingUpload) bool { return !now.Before(entry.last.Add(time.Hour)) })
	file := u.files[id.root]
	if file == nil {
		return nil, 0, wire.Error_NOT_FOUND
	}
	if u.active[id.peer] {
		return nil, 0, wire.Error_BUSY
	}
	index := slices.IndexFunc(u.waiting, func(entry waitingUpload) bool { return entry.id.peer == id.peer })
	if len(u.active) < u.slots && (len(u.waiting) == 0 || index == 0) {
		u.active[id.peer] = true
		if index == 0 {
			u.waiting = slices.Delete(u.waiting, 0, 1)
		}
		return file, 0, wire.Error_UNKNOWN
	}
	if index < 0 {
		if len(u.waiting) == maxWaiting || !u.queueAddressAllowed(address) {
			return nil, 0, wire.Error_BUSY
		}
		index = len(u.waiting)
		u.waiting = append(u.waiting, waitingUpload{id, address, now})
	} else {
		if u.waiting[index].id.root != id.root || u.waiting[index].address != address {
			return nil, 0, wire.Error_BUSY
		}
		u.waiting[index].last = now
	}
	return file, uint32(index + 1), wire.Error_UNKNOWN
}

// Handler handles the file-stream branch of Session.ServeExchange.
func (u *Uploader) Handler(session *protocol.Session) protocol.FileHandler {
	return func(ctx context.Context, stream *transport.Stream, first protocol.Frame) error {
		request := new(wire.FileRequest)
		if err := first.Decode(request); err != nil || len(request.Root) != 32 ||
			len(request.Relays4)%22 != 0 || len(request.Relays6)%34 != 0 {
			return finishError(stream, wire.Error_MALFORMED)
		}
		address, err := endpoint.UDP(session.RemoteAddr())
		if err != nil {
			return finishError(stream, wire.Error_DENIED)
		}
		id := uploadID{peer: session.PeerNodeID(), root: filehash.Digest(request.Root)}
		if request.Done {
			u.mu.Lock()
			u.waiting = slices.DeleteFunc(u.waiting, func(entry waitingUpload) bool { return entry.id.peer == id.peer })
			u.mu.Unlock()
			return stream.Close()
		}
		file, rank, code := u.assign(id, address.Addr(), time.Now())
		if code != wire.Error_UNKNOWN {
			return finishError(stream, code)
		}
		if rank == 0 {
			defer func() { u.mu.Lock(); delete(u.active, id.peer); u.mu.Unlock() }()
		}
		status := &wire.FileStatus{Size: file.Size(), Have: []byte{}, Rank: proto.Uint32(rank), Recheck: proto.Uint32(0)}
		if !request.Brief {
			status.Name = file.name
			status.Ed2K = file.alias[:]
		}
		if rank > 0 {
			status.Recheck = proto.Uint32(1800)
		}
		if err := protocol.WriteFrame(stream, status, true); err != nil {
			return err
		}
		if rank > 0 {
			return stream.Close()
		}
		return u.serveFile(ctx, stream, file, id, address.Addr())
	}
}

func (u *Uploader) serveFile(ctx context.Context, stream *transport.Stream, file *SharedFile, id uploadID, address netip.Addr) error {
	for {
		frame, err := protocol.ReadFrame(stream)
		if err == io.EOF {
			return stream.Close()
		}
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		switch frame.Type {
		case protocol.TypeFileRequest:
			next := new(wire.FileRequest)
			if err := frame.Decode(next); err != nil {
				return finishError(stream, wire.Error_MALFORMED)
			}
			if next.Done {
				return stream.Close()
			}
		case protocol.TypeHashRequest:
			request := new(wire.HashRequest)
			if err := frame.Decode(request); err != nil {
				return finishError(stream, wire.Error_MALFORMED)
			}

			n := uint64(0)
			if file.Size() > 0 {
				n = 1 + (file.Size()-1)/filehash.BlockSize
			}
			count := uint64(request.Count)
			if n <= 1 || request.First >= n || count == 0 || count > filehash.MaxHashCount || count > n-request.First {
				return finishError(stream, wire.Error_MALFORMED)
			}
			if !u.hashes.charge(id, address, n, count, u.named, time.Now()) {
				if err := protocol.WriteFrame(stream, &wire.Error{Code: wire.Error_BUSY}, false); err != nil {
					return err
				}
				continue
			}
			proof, err := file.tree.Proof(request.First, request.Count)
			if err != nil {
				return finishError(stream, wire.Error_MALFORMED)
			}
			if err := protocol.WriteFrame(stream, proof, true); err != nil {
				return err
			}
		case protocol.TypeBlockRequest:
			request := new(wire.BlockRequest)
			if err := frame.Decode(request); err != nil || !validRanges(request, file.Size()) {
				return finishError(stream, wire.Error_MALFORMED)
			}
			if len(request.Offset) > maxRanges {
				return finishError(stream, wire.Error_DENIED)
			}
			for i, offset := range request.Offset {
				block := make([]byte, request.Length[i])
				if n, err := file.reader.ReadAt(block, int64(offset)); n != len(block) || err != nil && !errors.Is(err, io.EOF) ||
					file.tree.VerifyBlock(offset/filehash.BlockSize, block) != nil {
					return finishError(stream, wire.Error_DENIED)
				}
				if err := protocol.WriteFrame(stream, &wire.Block{Offset: offset, Size: uint32(len(block))}, false); err != nil {
					return err
				}
				if err := writeBlock(stream, block); err != nil {
					return err
				}
			}
		case protocol.TypeBadBlock, protocol.TypeError:
			return stream.Close()
		default:
			return finishError(stream, wire.Error_UNSUPPORTED)
		}
	}
}

func validRanges(r *wire.BlockRequest, size uint64) bool {
	if len(r.Offset) == 0 || len(r.Offset) != len(r.Length) {
		return false
	}
	seen := make(map[uint64]bool)
	for i, offset := range r.Offset {
		if offset%filehash.BlockSize != 0 || offset >= size || uint64(r.Length[i]) != min(size-offset, filehash.BlockSize) || seen[offset] {
			return false
		}
		seen[offset] = true
	}
	return true
}

func finishError(stream *transport.Stream, code wire.Error_Code) error {
	if err := protocol.WriteFrame(stream, &wire.Error{Code: code}, false); err != nil {
		return err
	}
	return stream.Close()
}

func writeBlock(w io.Writer, block []byte) error {
	n, err := w.Write(block)
	if err == nil && n != len(block) {
		return io.ErrShortWrite
	}
	return err
}
