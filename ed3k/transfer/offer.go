package transfer

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"mymule/ed3k/filehash"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

type offer struct {
	session *protocol.Session
	stream  *transport.Stream
	done    chan struct{}
}

// Offer accepts only a matching outstanding request from this authenticated
// uploader. The original download worker remains the sole writer to storage.
func (d *Downloader) Offer(ctx context.Context, s *protocol.Session, stream *transport.Stream, frame protocol.Frame) error {
	req := new(wire.SlotOffer)
	if frame.Decode(req) != nil || len(req.Root) != 32 {
		return finishError(stream, wire.Error_MALFORMED)
	}
	id := uploadID{s.PeerNodeID(), filehash.Digest(req.Root)}
	d.mu.Lock()
	ch := d.waiting[id]
	d.mu.Unlock()
	if ch == nil {
		return finishError(stream, wire.Error_DENIED)
	}
	o := offer{s, stream, make(chan struct{})}
	select {
	case ch <- o:
		<-o.done
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(5 * time.Second):
		return finishError(stream, wire.Error_NOT_FOUND)
	}
}

func (d *Downloader) await(ctx context.Context, id uploadID, q *Queued, size uint64, job *assembly) error {
	ch := make(chan offer)
	d.mu.Lock()
	if d.waiting == nil {
		d.waiting = make(map[uploadID]chan offer)
	}
	if d.waiting[id] != nil {
		d.mu.Unlock()
		return q
	}
	d.waiting[id] = ch
	d.mu.Unlock()
	defer func() { d.mu.Lock(); delete(d.waiting, id); d.mu.Unlock() }()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(q.Recheck):
		return &Queued{Rank: q.Rank}
	case o := <-ch:
		defer close(o.done)
		if !d.allowed(id, time.Now()) {
			_ = finishError(o.stream, wire.Error_DENIED)
			return transport.ErrPeerDenied
		}
		_ = o.stream.SetWriteDeadline(time.Now().Add(25 * time.Second))
		if err := protocol.WriteFrame(o.stream, &wire.FileRequest{Root: id.root[:]}, false); err != nil {
			o.stream.CancelWrite(0)
			o.stream.CancelRead(0)
			return err
		}
		return d.receive(ctx, o.session, o.stream, id.root, size, nil, job)
	}
}

type Callback func(context.Context, nodeID, netip.AddrPort, []byte, []byte) (*protocol.Session, error)

// RunOffers reserves free slots in queue order. An unreachable entry retains
// its position but does not prevent the next peer from being served.
func (u *Uploader) RunOffers(ctx context.Context, dial Callback) {
	for ctx.Err() == nil {
		u.mu.Lock()
		changed := u.changed
		u.waiting = slices.DeleteFunc(u.waiting, func(w waitingUpload) bool { return time.Since(w.last) >= time.Hour && u.owners[w.id.peer] == nil })
		free := u.slots - len(u.active)
		for i, w := range u.waiting {
			if free <= 0 {
				break
			}
			if w.skip || w.failures >= 2 {
				continue
			}
			free--
			if u.owners[w.id.peer] != nil || u.switching[w.id.peer] || w.offering || !w.endpoint.IsValid() {
				continue
			}
			u.waiting[i].offering = true
			go u.offerSlot(ctx, w, dial)
		}
		u.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-time.After(time.Minute):
		}
	}
}

func (u *Uploader) offerSlot(ctx context.Context, w waitingUpload, dial Callback) {
	defer func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		for i, entry := range u.waiting {
			if entry.id != w.id || !entry.offering {
				continue
			}
			entry.offering = false
			if u.owners[w.id.peer] == nil {
				entry.failures++
				entry.skip = true
			}
			u.waiting[i] = entry
		}
		u.notify()
	}()
	attempt, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	s := w.session
	if s == nil || s.Context().Err() != nil {
		var err error
		s, err = dial(attempt, w.id.peer, w.endpoint, w.relays4, w.relays6)
		if err != nil || s == nil || s.PeerNodeID() != w.id.peer {
			return
		}
	}
	stream, err := s.OpenOffer(attempt, &wire.SlotOffer{Root: w.id.root[:]})
	if err != nil {
		return
	}
	defer stream.CancelRead(0)
	deadline, _ := attempt.Deadline()
	_ = stream.SetDeadline(deadline)
	frame, err := protocol.ReadFrame(stream)
	if err != nil {
		stream.CancelWrite(0)
		return
	}
	if frame.Type == protocol.TypeError {
		remote := new(wire.Error)
		if frame.Decode(remote) == nil && (remote.Code == wire.Error_DENIED || remote.Code == wire.Error_NOT_FOUND) {
			u.mu.Lock()
			if u.owners[w.id.peer] == nil {
				u.waiting = slices.DeleteFunc(u.waiting, func(other waitingUpload) bool { return other.id == w.id && other.offering })
			}
			u.mu.Unlock()
		}
		_ = stream.Close()
		return
	}
	if frame.Type != protocol.TypeFileRequest {
		_ = finishError(stream, wire.Error_MALFORMED)
		return
	}
	u.mu.Lock()
	present := u.owners[w.id.peer] != nil
	u.mu.Unlock()
	if present {
		_ = stream.Close()
		return
	}
	_ = stream.SetDeadline(time.Time{})
	cancel()
	if err := u.Handler(s)(ctx, stream, frame); err != nil && !errors.Is(err, context.Canceled) {
		stream.CancelWrite(0)
	}
}
