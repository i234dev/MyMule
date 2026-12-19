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

// waiter is the worker of one (uploader, file) of a job. ch is read only
// while the worker waits for a SlotOffer.
type waiter struct {
	ch chan offer
}

const maxPlaces = 4096

// register makes the caller the worker of id, or returns nil if another
// worker already is.
func (d *Downloader) register(id uploadID) *waiter {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.waiting == nil {
		d.waiting = make(map[uploadID]*waiter)
	}
	if d.waiting[id] != nil {
		return nil
	}
	w := &waiter{ch: make(chan offer)}
	d.waiting[id] = w
	return w
}

func (d *Downloader) unregister(id uploadID, w *waiter) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.waiting[id] == w {
		delete(d.waiting, id)
	}
}

// remember records a queue place. The uploader keeps it until 30 min after
// the come-back time it told, or 30 min after the connection of a place
// told to stay connected ends (§12.5).
func (d *Downloader) remember(id uploadID, recheck time.Duration) {
	if d == nil {
		return
	}
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.places == nil {
		d.places = make(map[uploadID]time.Time)
	}
	for k, until := range d.places {
		if !now.Before(until) {
			delete(d.places, k)
		}
	}
	if _, ok := d.places[id]; !ok && len(d.places) >= maxPlaces {
		return
	}
	d.places[id] = now.Add(recheck + 30*time.Minute)
}

// forget drops a place after FileRequest{done} released it.
func (d *Downloader) forget(id uploadID) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.places, id)
}

// Offer answers a SlotOffer (§12.5). The worker waiting for it takes the
// exchange over as its file stream. A worker busy with its own file stream
// to this uploader keeps that one: the offer closes unanswered. A place
// whose job runs without a worker for this uploader takes the offer with a
// new worker of that job: an offer left unanswered without a stream open is
// a failed one, and after two the uploader offers no more (§12.5). A place
// no longer wanted gets NOT_FOUND, and an offer for no place DENIED.
func (d *Downloader) Offer(ctx context.Context, s *protocol.Session, stream *transport.Stream, frame protocol.Frame) error {
	req := new(wire.SlotOffer)
	if frame.Decode(req) != nil || len(req.Root) != 32 {
		return finishError(stream, wire.Error_MALFORMED)
	}
	id := uploadID{s.PeerNodeID(), filehash.Digest(req.Root)}
	if d.streamOpen(id.peer) {
		// Our file stream open to this uploader keeps the slot there:
		// the offer closes unanswered (§12.5).
		return stream.Close()
	}
	now := time.Now()
	d.mu.Lock()
	w := d.waiting[id]
	until, placed := d.places[id]
	placed = placed && now.Before(until)
	jobs := d.jobs[id.root]
	var job *assembly
	if w == nil && placed && len(jobs) > 0 {
		job = jobs[0]
		job.workers.Add(1) // under mu: Assemble waits for it
		job.join(id.peer)
	}
	if w == nil && !placed || w == nil && len(jobs) == 0 {
		delete(d.places, id)
	}
	d.mu.Unlock()
	switch {
	case w != nil:
	case job != nil:
		defer job.workers.Done()
		wctx, cancel := context.WithTimeout(job.ctx, 5*time.Hour)
		defer cancel()
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		_ = d.download(wctx, s, id.root, job.size, nil, job, &offer{s, stream, make(chan struct{})})
		job.leave(id.peer)
		select {
		case job.offerEnded <- struct{}{}:
		default: // another completion already wakes the coordinator
		}
		return nil
	case placed:
		return finishError(stream, wire.Error_NOT_FOUND)
	default:
		return finishError(stream, wire.Error_DENIED)
	}
	o := offer{s, stream, make(chan struct{})}
	select {
	case w.ch <- o:
		<-o.done
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(5 * time.Second):
		return stream.Close()
	}
}

// await waits for a SlotOffer until the told recheck runs out, then returns
// a Queued without an offer: time to come back.
func (d *Downloader) await(ctx context.Context, w *waiter, q *Queued, until time.Time) (*offer, error) {
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, &Queued{Rank: q.Rank, Recheck: q.Recheck}
	case o := <-w.ch:
		return &o, nil
	}
}

// takeOffer answers the offer with a first FileRequest; the exchange then
// continues as the file stream. With our file stream for another file open
// to the uploader the offer closes unanswered: the slot is granted there
// (§12.5).
func (d *Downloader) takeOffer(ctx context.Context, id uploadID, o *offer, size uint64, dst *counted, job *assembly, movable bool, turn *streamTurn) error {
	defer close(o.done)
	if !d.allowed(id, time.Now()) {
		_ = finishError(o.stream, wire.Error_DENIED)
		return transport.ErrPeerDenied
	}
	if err := turn.take(ctx, false); err != nil {
		_ = o.stream.Close()
		return err
	}
	_ = o.stream.SetWriteDeadline(time.Now().Add(25 * time.Second))
	if err := protocol.WriteFrame(o.stream, &wire.FileRequest{Root: id.root[:], Brief: true}, false); err != nil {
		o.stream.CancelWrite(0)
		o.stream.CancelRead(0)
		return err
	}
	return d.receive(ctx, o.session, o.stream, id.root, size, dst, job, movable)
}

type Callback func(context.Context, nodeID, netip.AddrPort, []byte, []byte) (*protocol.Session, error)

// RunOffers reserves free slots in queue order. An unreachable entry retains
// its position but does not prevent the next peer from being served.
func (u *Uploader) RunOffers(ctx context.Context, dial Callback) {
	for ctx.Err() == nil {
		u.mu.Lock()
		changed := u.changed
		now := time.Now()
		u.pruneLocked(now)
		free := u.slots - len(u.active)
		// Entries skipped after their turn get a slot left free by
		// everyone else (§12.5: contact the next downloader at once).
		for _, skipped := range []bool{false, true} {
			for i, w := range u.waiting {
				if free <= 0 {
					break
				}
				// No readable piece for now: next entry first (§12.5).
				if w.skip != skipped || !u.servableLocked(w, now) {
					continue
				}
				free--
				if u.owners[w.id.peer] != nil || u.switching[w.id.peer] || w.offering || !w.endpoint.IsValid() {
					continue
				}
				u.waiting[i].offering = true
				go u.offerSlot(ctx, w, dial)
			}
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
				// An entry told to stay connected has no come-back
				// time; it ends 30 min after the failed offer (§12.5).
				entry.failures++
				entry.skip = true
				if keep := time.Now().Add(entryGrace); entry.expires.Before(keep) {
					entry.expires = keep
				}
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
