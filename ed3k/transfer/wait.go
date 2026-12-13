package transfer

import (
	"context"
	"net/netip"
	"slices"
	"time"

	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

// notify wakes all connected waiters. Only the head entries can claim slots.
// The caller holds u.mu.
func (u *Uploader) notify() {
	close(u.changed)
	u.changed = make(chan struct{})
}

func (u *Uploader) release(id uploadID) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.active, id.peer)
	u.notify()
}

// wait keeps the front of the queue connected. A wakeup is only a hint;
// assign rechecks availability, file identity, capacity and queue order.
func (u *Uploader) wait(ctx context.Context, s *protocol.Session, stream *transport.Stream, id uploadID, ip netip.Addr) (*SharedFile, error) {
	keep := time.NewTicker(20 * time.Second)
	defer keep.Stop()
	ping := time.NewTicker(30 * time.Minute)
	defer ping.Stop()
	for {
		u.mu.Lock()
		changed := u.changed
		index := slices.IndexFunc(u.waiting, func(w waitingUpload) bool { return w.id == id })
		if index >= 0 && index < u.slots-len(u.active) && !u.switching[id.peer] {
			ready := make(chan struct{})
			close(ready)
			changed = ready
		}
		u.mu.Unlock()
		if index < 0 {
			return nil, stream.Close()
		}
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
		case <-ping.C:
			_ = stream.SetDeadline(time.Now().Add(30 * time.Second))
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if err := protocol.WriteFrame(stream, &wire.FileStatus{Ping: true}, false); err != nil {
				return nil, err
			}
			req := new(wire.FileRequest)
			if err := readMessage(stream, req); err != nil {
				return nil, err
			}
			if req.Done {
				u.mu.Lock()
				u.waiting = slices.DeleteFunc(u.waiting, func(w waitingUpload) bool { return w.id == id })
				u.notify()
				u.mu.Unlock()
				return nil, stream.Close()
			}
			_ = stream.SetDeadline(time.Time{})
		}
		u.mu.Lock()
		o := u.owners[id.peer]
		if o == nil || o.stream != stream {
			u.mu.Unlock()
			return nil, stream.Close()
		}
		if u.switching[id.peer] {
			u.mu.Unlock()
			continue
		}
		file, rank, code := u.assignLocked(id, ip, time.Now())
		if rank == 0 && code == wire.Error_UNKNOWN {
			o.turn = &turn{start: time.Now()}
		}
		u.mu.Unlock()
		if code != wire.Error_UNKNOWN {
			return nil, finishError(stream, code)
		}
		if rank == 0 {
			return file, nil
		}
	}
}
