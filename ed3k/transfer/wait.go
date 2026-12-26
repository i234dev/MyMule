package transfer

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/filehash"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

// pingInterval: a connected queued downloader gets a ping this often (§12.5).
// A variable for tests.
var pingInterval = 30 * time.Minute

func (u *Uploader) notify() { close(u.changed); u.changed = make(chan struct{}) }

// restorePlace puts back the queue place o was granted a slot from, when
// the FileStatus granting it could not be written (review X39).
func (u *Uploader) restorePlace(o *owner) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.owners[o.id.peer] != o || slices.ContainsFunc(u.waiting, func(w waitingUpload) bool { return w.id.peer == o.id.peer }) {
		return
	}
	u.waiting = slices.Insert(u.waiting, min(o.placeIndex, len(u.waiting)), o.place)
}

func (u *Uploader) release(id uploadID) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.active, id.peer)
	u.notify()
}

// One outstanding read lets a waiter receive a grant or answer a request at
// any time. A grant transfers that read to serveFile without losing a frame.
type readResult struct {
	frame protocol.Frame
	err   error
}

func readNext(s *transport.Stream) <-chan readResult {
	ch := make(chan readResult, 1)
	go func() {
		frame, err := protocol.ReadFrame(s)
		ch <- readResult{frame, err}
	}()
	return ch
}

func (u *Uploader) wait(ctx context.Context, o *owner, ip netip.Addr, file *SharedFile, told uint32) (*SharedFile, error) {
	stream, id, s := o.stream, o.id, o.session
	keep := time.NewTicker(20 * time.Second)
	defer keep.Stop()
	ping := time.NewTicker(pingInterval)
	defer ping.Stop()
	var replyBy <-chan time.Time
	o.read = readNext(stream)
	current := told
	for {
		u.mu.Lock()
		changed := u.changed
		index := slices.IndexFunc(u.waiting, func(w waitingUpload) bool { return w.id == id })
		if u.owners[id.peer] != o || index < 0 && !u.switching[id.peer] {
			u.mu.Unlock()
			return nil, stream.Close()
		}
		if !u.switching[id.peer] {
			place := u.waiting[index]
			ready, rank, code := u.assignLocked(id, ip, time.Now())
			if code != wire.Error_UNKNOWN {
				u.mu.Unlock()
				return nil, finishError(stream, code)
			}
			if rank == 0 {
				o.place, o.placeIndex = place, index
				o.turn = &turn{start: time.Now()}
				u.mu.Unlock()
				return ready, nil
			}
			current = rank
		}
		u.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-stream.Context().Done():
			return nil, stream.Context().Err()
		case <-s.Context().Done():
			return nil, s.Context().Err()
		case <-changed:
		case <-keep.C:
			s.Ping()
		case <-replyBy:
			return nil, stream.Close()
		case <-ping.C:
			// The ping carries rank if changed (§12.5).
			status := &wire.FileStatus{Ping: true}
			if current != told {
				status.Rank, told = proto.Uint32(current), current
			}
			_ = stream.SetWriteDeadline(time.Now().Add(writeWait))
			if err := protocol.WriteFrame(stream, status, false); err != nil {
				return nil, err
			}
			replyBy = time.After(30 * time.Second)
		case result := <-o.read:
			if !u.current(o) || result.err == io.EOF {
				return nil, stream.Close()
			}
			if result.err != nil {
				return nil, result.err
			}
			switch result.frame.Type {
			case protocol.TypeHashRequest:
				if done, _, err := u.sendProof(stream, result.frame, file, id, ip, true); done || err != nil {
					return nil, err
				}
			case protocol.TypeFileRequest:
				req := new(wire.FileRequest)
				if result.frame.Decode(req) != nil || !o.updateRelays(req) {
					return nil, finishError(stream, wire.Error_MALFORMED)
				}
				o.noteHave(req.Have, file.Size())
				u.mu.Lock()
				for i, w := range u.waiting {
					if w.id == id && u.owners[id.peer] == o {
						u.waiting[i].relays4, u.waiting[i].relays6 = o.relays4, o.relays6
					}
				}
				u.mu.Unlock()
				replyBy = nil
				if req.Done {
					u.drop(id)
					return nil, stream.Close()
				}
				if req.WantSources > 0 {
					if err := u.answerSources(stream, id, req.WantSources, time.Now()); err != nil {
						return nil, err
					}
				}
			case protocol.TypeError:
				return nil, stream.Close()
			case protocol.TypeBlockRequest:
				return nil, finishError(stream, wire.Error_DENIED)
			default:
				return nil, finishError(stream, wire.Error_UNSUPPORTED)
			}
			o.read = readNext(stream)
		}
	}
}

// HashAnswer pacing (§12.4): the uploader gives up an answer only when the
// downloader takes none of its bytes for answerStall, or the answer is not
// handed over whole within answerLimit. Variables for tests.
var (
	answerStall = 30 * time.Second
	answerLimit = 10 * time.Minute
)

// paced writes in chunks, each within answerStall of the last one taken and
// all of them before the hard limit.
type paced struct {
	stream *transport.Stream
	hard   time.Time
	stall  time.Duration
}

const pacedChunk = 16 << 10

func (p paced) Write(b []byte) (int, error) {
	written := 0
	for len(b) > 0 {
		deadline := time.Now().Add(p.stall)
		if p.hard.Before(deadline) {
			deadline = p.hard
		}
		_ = p.stream.SetWriteDeadline(deadline)
		n, err := p.stream.Write(b[:min(len(b), pacedChunk)])
		written += n
		b = b[n:]
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

// sendProof is shared by queued and active peers. BUSY and NOT_FOUND are
// recoverable hash errors and never close the exchange (§12.4). answered
// reports a HashAnswer handed whole to QUIC.
func (u *Uploader) sendProof(stream *transport.Stream, frame protocol.Frame, file *SharedFile, id uploadID, address netip.Addr, queued bool) (closed, answered bool, err error) {
	request := new(wire.HashRequest)
	if frame.Decode(request) != nil {
		return true, false, finishError(stream, wire.Error_MALFORMED)
	}
	n := uint64(0)
	if file.Size() > 0 {
		n = 1 + (file.Size()-1)/filehash.BlockSize
	}
	count := uint64(request.Count)
	if n <= 1 || request.First >= n || count == 0 || count > filehash.MaxHashCount || count > n-request.First {
		return true, false, finishError(stream, wire.Error_MALFORMED)
	}
	_ = stream.SetWriteDeadline(time.Now().Add(30 * time.Second))
	defer stream.SetWriteDeadline(time.Time{})
	if queued && count > filehash.MaxQueuedHashCount {
		// No fault: a lower count fits at once.
		return false, false, protocol.WriteFrame(stream, &wire.Error{Code: wire.Error_BUSY}, false)
	}
	if _, kept := file.tree.(*storedTree); kept {
		// Its values come from disk: charged first, or requests over the
		// budget would still cost the reading.
		if ok, retry := u.hashes.charge(id, address, n, count, u.named, time.Now()); !ok {
			return false, false, protocol.WriteFrame(stream, &wire.Error{Code: wire.Error_BUSY, RetryAfter: retry}, false)
		}
	}
	// Values not held are refused before anything is charged.
	proof, err := file.tree.Proof(request.First, request.Count)
	if errors.Is(err, filehash.ErrUnavailable) {
		return false, false, protocol.WriteFrame(stream, &wire.Error{Code: wire.Error_NOT_FOUND}, false)
	}
	if err != nil {
		if _, kept := file.tree.(*storedTree); kept {
			return true, false, finishError(stream, wire.Error_NOT_FOUND)
		}
		return true, false, finishError(stream, wire.Error_MALFORMED)
	}
	if _, kept := file.tree.(*storedTree); !kept {
		if ok, retry := u.hashes.charge(id, address, n, count, u.named, time.Now()); !ok {
			return false, false, protocol.WriteFrame(stream, &wire.Error{Code: wire.Error_BUSY, RetryAfter: retry}, false)
		}
	}
	if err := protocol.WriteFrame(paced{stream, time.Now().Add(answerLimit), u.answerStall}, proof, true); err != nil {
		return false, false, err
	}
	return false, true, nil
}
