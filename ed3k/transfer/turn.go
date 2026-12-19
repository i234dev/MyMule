package transfer

import (
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/filehash"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

// A turn follows the authenticated downloader across file switches.
type turn struct {
	start time.Time
	bytes atomic.Uint64
}

type owner struct {
	relays4, relays6 []byte
	read             <-chan readResult
	id               uploadID
	stream           *transport.Stream
	session          *protocol.Session
	turn             *turn
	hold             *time.Timer
	// place is the queue entry a slot was granted from, at placeIndex.
	place      waitingUpload
	placeIndex int
	// complete: the downloader's last FileRequest.have shows the whole
	// file, so its slot ends without a hold (§12.5).
	complete atomic.Bool
}

// noteHave notes the have of a FileRequest from the downloader; absent is
// unchanged. Its missing bits are 0 (§12.1).
func (o *owner) noteHave(have []byte, size uint64) {
	if have == nil {
		return
	}
	pieces := uint64(0)
	if size > 0 {
		pieces = 1 + (size-1)/filehash.PieceSize
	}
	complete := uint64(len(have))*8 >= pieces
	for p := uint64(0); complete && p < pieces; p++ {
		complete = have[p/8]&(1<<(p%8)) != 0
	}
	o.complete.Store(complete)
}

// attach serializes admission for one identity without holding the queue lock
// during network I/O. The former stream finishes any block already in flight.
func (u *Uploader) attach(o *owner, addr netip.AddrPort, brief bool, want uint32) (*SharedFile, uint32, error) {
	u.mu.Lock()
	old := u.owners[o.id.peer]
	if u.switching[o.id.peer] {
		u.mu.Unlock()
		return nil, 0, finishError(o.stream, wire.Error_BUSY)
	}
	now := time.Now()
	file := u.files[o.id.root]
	var rank uint32
	var code wire.Error_Code
	prev := false
	var prevEntry waitingUpload
	prevIndex := 0
	if old != nil && old.turn != nil && u.active[o.id.peer] {
		if file == nil {
			code = wire.Error_NOT_FOUND
		} else {
			o.turn = old.turn
		}
	} else {
		// A switch whose FileStatus fails changes nothing: the entry keeps
		// its file and switch time (§12.5, review X26).
		if i := slices.IndexFunc(u.waiting, func(w waitingUpload) bool { return w.id.peer == o.id.peer }); i >= 0 {
			prev, prevEntry, prevIndex = true, u.waiting[i], i
		}
		file, rank, code = u.assignLocked(o.id, addr.Addr(), now)
	}
	if code != wire.Error_UNKNOWN {
		u.mu.Unlock()
		return nil, 0, finishError(o.stream, code)
	}
	if rank == 0 && o.turn == nil {
		o.turn = &turn{start: now}
	}
	u.switching[o.id.peer] = true
	u.mu.Unlock()
	status := &wire.FileStatus{Size: file.Size(), Have: append([]byte{}, file.have...), Rank: &rank, Recheck: proto.Uint32(0)}
	if !brief {
		status.Name = file.name
		if len(file.have) == 0 {
			status.Ed2K = file.alias[:]
		}
	}
	if recheck := recheckFor(rank); rank > 0 && recheck > 0 {
		status.Recheck = proto.Uint32(uint32(recheck / time.Second))
	}
	if want > 0 {
		u.mu.Lock()
		status.Sources, _ = u.pickSourcesLocked(o.id, want, now)
		u.mu.Unlock()
	}
	_ = o.stream.SetWriteDeadline(time.Now().Add(30 * time.Second))
	err := protocol.WriteFrame(o.stream, status, true)
	_ = o.stream.SetWriteDeadline(time.Time{})
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.switching, o.id.peer)
	defer u.notify()
	if err != nil {
		if old == nil || old.turn == nil {
			delete(u.active, o.id.peer)
		}
		if prev {
			if i := slices.IndexFunc(u.waiting, func(w waitingUpload) bool { return w.id.peer == o.id.peer }); i >= 0 {
				u.waiting[i].id, u.waiting[i].switched, u.waiting[i].address = prevEntry.id, prevEntry.switched, prevEntry.address
			} else if u.owners[o.id.peer] == old {
				// Granted from the queue: the place comes back
				// (review X39).
				u.waiting = slices.Insert(u.waiting, min(prevIndex, len(u.waiting)), prevEntry)
			}
		}
		return nil, 0, err
	}
	if old != nil {
		if old.hold != nil {
			old.hold.Stop()
		}
		_ = old.stream.SetReadDeadline(time.Now())
	}
	if o.turn != nil {
		u.active[o.id.peer] = true
	}
	u.owners[o.id.peer] = o
	u.recordSourceLocked(o, addr, now)
	for i, w := range u.waiting {
		if w.id == o.id {
			u.waiting[i].session = o.session
			u.waiting[i].endpoint = addr
			u.waiting[i].relays4, u.waiting[i].relays6 = o.relays4, o.relays6
			u.waiting[i].failures = 0
			u.waiting[i].skip = false
		}
	}
	return file, rank, nil
}

func (u *Uploader) current(o *owner) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.owners[o.id.peer] == o
}

func (u *Uploader) detach(o *owner, hold bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for u.switching[o.id.peer] {
		changed := u.changed
		u.mu.Unlock()
		<-changed
		u.mu.Lock()
	}
	if u.owners[o.id.peer] != o {
		return
	}
	if hold && o.complete.Load() {
		// The downloader's last have shows the complete file: no hold,
		// and the queue entry goes at once (§12.5, review X37).
		hold = false
		u.waiting = slices.DeleteFunc(u.waiting, func(w waitingUpload) bool { return w.id == o.id })
	}
	if hold && o.turn != nil && o.session.Context().Err() == nil {
		o.hold = time.AfterFunc(30*time.Second, func() { u.detach(o, false) })
		return
	}
	u.releaseLocked(o)
}

// releaseLocked ends o's slot or connected place at once.
func (u *Uploader) releaseLocked(o *owner) {
	delete(u.owners, o.id.peer)
	// A queued entry whose connection ends is kept 30 min (§12.5).
	keep := time.Now().Add(entryGrace)
	for i := range u.waiting {
		if u.waiting[i].id.peer == o.id.peer && u.waiting[i].expires.Before(keep) {
			u.waiting[i].expires = keep
		}
	}
	if o.turn != nil {
		delete(u.active, o.id.peer)
		for i := range u.waiting {
			if u.waiting[i].id != o.id {
				u.waiting[i].skip = false
			}
		}
	}
	u.notify()
}

// drop handles FileRequest{done}: the queue entry goes, and a slot held
// for this file after its stream ended is released without waiting out the
// hold (§12.5, review X37).
func (u *Uploader) drop(id uploadID) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.waiting = slices.DeleteFunc(u.waiting, func(w waitingUpload) bool { return w.id == id })
	if o := u.owners[id.peer]; o != nil && o.id == id && o.hold != nil {
		o.hold.Stop()
		u.releaseLocked(o)
	}
	u.notify()
}

// Retain at most two compact contacts per family. The callback validates
// address policy and authenticates any relay before requesting signalling.
func (o *owner) updateRelays(req *wire.FileRequest) bool {
	if len(req.Relays4)%22 != 0 || len(req.Relays6)%34 != 0 {
		return false
	}
	if req.Relays4 != nil {
		o.relays4 = slices.Clone(req.Relays4[:min(len(req.Relays4), 44)])
	}
	if req.Relays6 != nil {
		o.relays6 = slices.Clone(req.Relays6[:min(len(req.Relays6), 68)])
	}
	return true
}
