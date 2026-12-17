package transfer

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"time"

	"mymule/ed3k/filehash"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

func (u *Uploader) notify() { close(u.changed); u.changed = make(chan struct{}) }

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

func (u *Uploader) wait(ctx context.Context, o *owner, ip netip.Addr, file *SharedFile) (*SharedFile, error) {
	stream, id, s := o.stream, o.id, o.session
	keep := time.NewTicker(20 * time.Second)
	defer keep.Stop()
	ping := time.NewTicker(30 * time.Minute)
	defer ping.Stop()
	var replyBy <-chan time.Time
	o.read = readNext(stream)
	for {
		u.mu.Lock()
		changed := u.changed
		index := slices.IndexFunc(u.waiting, func(w waitingUpload) bool { return w.id == id })
		if u.owners[id.peer] != o || index < 0 && !u.switching[id.peer] {
			u.mu.Unlock()
			return nil, stream.Close()
		}
		if !u.switching[id.peer] {
			ready, rank, code := u.assignLocked(id, ip, time.Now())
			if code != wire.Error_UNKNOWN {
				u.mu.Unlock()
				return nil, finishError(stream, code)
			}
			if rank == 0 {
				o.turn = &turn{start: time.Now()}
				u.mu.Unlock()
				return ready, nil
			}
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
			if err := protocol.WriteFrame(stream, &wire.FileStatus{Ping: true}, false); err != nil {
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
				if done, err := u.sendProof(stream, result.frame, file, id, ip, true); done || err != nil {
					return nil, err
				}
			case protocol.TypeFileRequest:
				req := new(wire.FileRequest)
				if result.frame.Decode(req) != nil || !o.updateRelays(req) {
					return nil, finishError(stream, wire.Error_MALFORMED)
				}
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

// sendProof is shared by queued and active peers. BUSY and NOT_FOUND are
// recoverable hash errors and never close the exchange (§12.4).
func (u *Uploader) sendProof(stream *transport.Stream, frame protocol.Frame, file *SharedFile, id uploadID, address netip.Addr, queued bool) (bool, error) {
	request := new(wire.HashRequest)
	if frame.Decode(request) != nil {
		return true, finishError(stream, wire.Error_MALFORMED)
	}
	n := uint64(0)
	if file.Size() > 0 {
		n = 1 + (file.Size()-1)/filehash.BlockSize
	}
	count := uint64(request.Count)
	if n <= 1 || request.First >= n || count == 0 || count > filehash.MaxHashCount || count > n-request.First {
		return true, finishError(stream, wire.Error_MALFORMED)
	}
	_ = stream.SetWriteDeadline(time.Now().Add(30 * time.Second))
	defer stream.SetWriteDeadline(time.Time{})
	if queued && count > filehash.MaxQueuedHashCount {
		// No fault: a lower count fits at once.
		return false, protocol.WriteFrame(stream, &wire.Error{Code: wire.Error_BUSY}, false)
	}
	// Values not held are refused before anything is charged.
	proof, err := file.tree.Proof(request.First, request.Count)
	if errors.Is(err, filehash.ErrUnavailable) {
		return false, protocol.WriteFrame(stream, &wire.Error{Code: wire.Error_NOT_FOUND}, false)
	}
	if err != nil {
		return true, finishError(stream, wire.Error_MALFORMED)
	}
	if ok, retry := u.hashes.charge(id, address, n, count, u.named, time.Now()); !ok {
		return false, protocol.WriteFrame(stream, &wire.Error{Code: wire.Error_BUSY, RetryAfter: retry}, false)
	}
	return false, protocol.WriteFrame(stream, proof, true)
}
