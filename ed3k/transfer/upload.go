package transfer

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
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
	offering bool
	session  *protocol.Session
	endpoint netip.AddrPort
	switched time.Time
	failures int
	skip     bool
	id       uploadID
	address  netip.Addr
	last     time.Time
}

// Uploader serves locally indexed complete files and bounds concurrent uploads.
type Uploader struct {
	owners       map[nodeID]*owner
	switching    map[nodeID]bool
	reports      map[reportedBlock]time.Time
	byPeer       map[nodeID][]time.Time
	pruneReports time.Time
	mu           sync.Mutex
	files        map[filehash.Digest]*SharedFile
	active       map[[identity.NodeIDSize]byte]bool
	waiting      []waitingUpload
	changed      chan struct{}
	slots        int
	named        bool
	hashes       hashBudget
}

func NewUploader(slots int, named bool) *Uploader {
	return &Uploader{owners: make(map[nodeID]*owner), switching: make(map[nodeID]bool), changed: make(chan struct{}), files: make(map[filehash.Digest]*SharedFile), active: make(map[[identity.NodeIDSize]byte]bool), slots: max(slots, 1), named: named}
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
	u.notify()
	u.waiting = slices.DeleteFunc(u.waiting, func(entry waitingUpload) bool { return entry.id.root == root })
}

func (u *Uploader) assign(id uploadID, address netip.Addr, now time.Time) (*SharedFile, uint32, wire.Error_Code) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.assignLocked(id, address, now)
}

func (u *Uploader) assignLocked(id uploadID, address netip.Addr, now time.Time) (*SharedFile, uint32, wire.Error_Code) {
	u.waiting = slices.DeleteFunc(u.waiting, func(entry waitingUpload) bool {
		return !now.Before(entry.last.Add(time.Hour)) && u.owners[entry.id.peer] == nil
	})
	file := u.files[id.root]
	if file == nil {
		return nil, 0, wire.Error_NOT_FOUND
	}
	if u.active[id.peer] {
		return nil, 0, wire.Error_BUSY
	}
	index := slices.IndexFunc(u.waiting, func(entry waitingUpload) bool { return entry.id.peer == id.peer })
	if index >= 0 && u.waiting[index].address != address {
		return nil, 0, wire.Error_BUSY
	}
	if index >= 0 && u.waiting[index].id.root != id.root {
		if now.Sub(u.waiting[index].switched) < 30*time.Minute {
			return nil, 0, wire.Error_BUSY
		}
		u.waiting[index].id = id
		u.waiting[index].switched = now
	}
	free := u.slots - len(u.active)
	for i, w := range u.waiting {
		if i == index {
			break
		}
		if w.skip || w.failures >= 2 {
			free++
		}
	}
	if free > 0 && (index >= 0 && index < free || index < 0 && len(u.waiting) < free) {
		u.active[id.peer] = true
		if index >= 0 {
			u.waiting = slices.Delete(u.waiting, index, index+1)
		}
		return file, 0, wire.Error_UNKNOWN
	}
	if index < 0 {
		if len(u.waiting) == maxWaiting || !u.queueAddressAllowed(address) {
			return nil, 0, wire.Error_BUSY
		}
		index = len(u.waiting)
		u.waiting = append(u.waiting, waitingUpload{id: id, address: address, last: now})
	} else {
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
			u.drop(id)
			return stream.Close()
		}
		o := &owner{id: id, stream: stream, session: session}
		file, rank, err := u.attach(o, address, request.Brief)
		if err != nil || file == nil {
			return err
		}
		hold := false
		defer func() { u.detach(o, hold) }()
		if rank > 16 {
			return stream.Close()
		}
		if rank > 0 {
			file, err = u.wait(ctx, session, stream, id, address.Addr())
			if err != nil || file == nil {
				return err
			}

			if err := protocol.WriteFrame(stream, &wire.FileStatus{Rank: proto.Uint32(0), Have: append([]byte{}, file.have...)}, true); err != nil {
				return err
			}
		}
		return u.serveFile(ctx, stream, file, id, address.Addr(), o, &hold)
	}
}

func (u *Uploader) serveFile(ctx context.Context, stream *transport.Stream, file *SharedFile, id uploadID, address netip.Addr, o *owner, hold *bool) error {
	idle := time.Now().Add(30 * time.Second)
	recent := make(map[uint64]time.Time)
	have := append([]byte{}, file.have...)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := stream.SetReadDeadline(idle); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !u.current(o) {
			return stream.Close()
		}
		frame, err := protocol.ReadFrame(stream)
		if !u.current(o) {
			return stream.Close()
		}
		if errors.Is(err, os.ErrDeadlineExceeded) && ctx.Err() == nil {
			return u.rotate(stream, id, address)
		}
		if err == nil {
			_ = stream.SetWriteDeadline(time.Now().Add(time.Minute))
		}
		if err != nil {
			*hold = true
		}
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
			if errors.Is(err, filehash.ErrUnavailable) {
				if err := protocol.WriteFrame(stream, &wire.Error{Code: wire.Error_NOT_FOUND}, false); err != nil {
					return err
				}
				continue
			}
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
				if !u.current(o) {
					return stream.Close()
				}
				if u.turnOver(time.Since(o.turn.start), o.turn.bytes.Load()) {
					return u.rotate(stream, id, address)
				}
				if !hasPiece(have, offset) {
					if err := protocol.WriteFrame(stream, &wire.FileStatus{Have: have}, true); err != nil {
						return err
					}
					continue
				}
				block := make([]byte, request.Length[i])
				if n, err := file.reader.ReadAt(block, int64(offset)); n != len(block) || err != nil && !errors.Is(err, io.EOF) ||
					file.tree.VerifyBlock(offset/filehash.BlockSize, block) != nil {
					piece := offset / filehash.PieceSize
					if piece/8 >= 512<<10 {
						return finishError(stream, wire.Error_DENIED)
					}
					for uint64(len(have)) <= piece/8 {
						have = append(have, 0xff)
					}
					have[piece/8] &^= 1 << (piece % 8)
					if err := protocol.WriteFrame(stream, &wire.FileStatus{Have: have}, true); err != nil {
						return err
					}
					continue
				}
				if err := protocol.WriteFrame(stream, &wire.Block{Offset: offset, Size: uint32(len(block))}, false); err != nil {
					return err
				}
				if err := writeBlock(stream, block); err != nil {
					return err
				}
				o.turn.bytes.Add(uint64(len(block)))
				if len(recent) >= 32768 {
					for off, at := range recent {
						if time.Since(at) >= 10*time.Minute {
							delete(recent, off)
						}
					}
					if len(recent) >= 32768 {
						for off := range recent {
							delete(recent, off)
							break
						}
					}
				}
				recent[offset] = time.Now()
				idle = time.Now().Add(30 * time.Second)
			}
		case protocol.TypeBadBlock:
			report := new(wire.BadBlock)
			if err := frame.Decode(report); err != nil {
				return finishError(stream, wire.Error_MALFORMED)
			}
			u.report(file, id, report.Offset, recent, time.Now())
		case protocol.TypeError:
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

func (u *Uploader) turnOver(age time.Duration, sent uint64) bool {
	if age < time.Hour && (sent < 16<<20 || age < time.Minute) {
		return false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.waiting) > 0
}

func (u *Uploader) rotate(stream *transport.Stream, id uploadID, address netip.Addr) error {
	u.mu.Lock()
	if len(u.waiting) >= maxWaiting || !u.queueAddressAllowed(address) {
		u.mu.Unlock()
		return finishError(stream, wire.Error_BUSY)
	}
	o := u.owners[id.peer]
	if o == nil || o.stream != stream {
		u.mu.Unlock()
		return stream.Close()
	}
	ep, _ := endpoint.UDP(o.session.RemoteAddr())
	u.waiting = append(u.waiting, waitingUpload{id: id, address: address, last: time.Now(), session: o.session, endpoint: ep, skip: true})
	rank := uint32(len(u.waiting))
	u.mu.Unlock()
	if err := protocol.WriteFrame(stream, &wire.FileStatus{Rank: &rank, Recheck: proto.Uint32(1800)}, false); err != nil {
		return err
	}
	return stream.Close()
}

// Info snapshots the metadata that may be published for a share.
func (u *Uploader) Info(root filehash.Digest) *wire.FileInfo {
	u.mu.Lock()
	defer u.mu.Unlock()
	f := u.files[root]
	if f == nil {
		return nil
	}
	info := &wire.FileInfo{Name: f.name, Root: root[:], Size: f.Size(), Sources: 1}
	if len(f.have) == 0 {
		info.Ed2K = slices.Clone(f.alias[:])
	}
	return info
}
