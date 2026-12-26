package transfer

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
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
	// DefaultSlots is the upload slot count when none is configured; an
	// uploader SHOULD offer at least 2 (§12.5).
	DefaultSlots = 2
	// Queued downloaders up to this rank stay connected (recheck 0); the
	// others come back after comeBack.
	connectedRanks = 16
	comeBack       = 1800 * time.Second
	// An entry is kept this long after the come-back time it was told, or
	// after the connection of an entry told to stay connected ends (§12.5).
	entryGrace = 30 * time.Minute
	// Lingering hung reads per stream; beyond, a block counts as unreadable
	// without a further read.
	maxHungReads = 4
)

// Variables for tests.
var (
	// §12.5: a slot with no outstanding range for this time is taken away.
	slotIdle = 30 * time.Second
	// §12.5: a changed have while a slot is held, at most once per this.
	haveInterval = 5 * time.Minute
)

// diskTimeout: a block not read within this time is a hung disk (§12.2).
const diskTimeout = 15 * time.Second

type uploadID struct {
	peer [identity.NodeIDSize]byte
	root filehash.Digest
}

type waitingUpload struct {
	relays4, relays6 []byte
	offering         bool
	session          *protocol.Session
	endpoint         netip.AddrPort
	switched         time.Time
	failures         int
	skip             bool
	id               uploadID
	address          netip.Addr
	expires          time.Time
}

// Uploader serves locally indexed complete files and bounds concurrent uploads.
type Uploader struct {
	// Throttle, when set, is called before each piece of file data is sent,
	// with its length: it waits for the caller's speed limit. Set before use.
	Throttle func(n int)
	// slotIdle and answerStall are the package defaults, copied at
	// construction so tests can shorten them per uploader.
	slotIdle, answerStall time.Duration
	owners                map[nodeID]*owner
	switching             map[nodeID]bool
	reports               map[reportedBlock]time.Time
	byPeer                map[nodeID][]time.Time
	pruneReports          time.Time
	mu                    sync.Mutex
	files                 map[filehash.Digest]*SharedFile
	active                map[[identity.NodeIDSize]byte]bool
	waiting               []waitingUpload
	changed               chan struct{}
	slots                 int
	named                 bool
	hashes                hashBudget
	sources               map[filehash.Digest]map[nodeID]sourceRecord
	sourcesSent           map[nodeID]time.Time
}

// NewUploader makes an uploader with the given slot count; 0 or less means
// DefaultSlots.
func NewUploader(slots int, named bool) *Uploader {
	if slots <= 0 {
		slots = DefaultSlots
	}
	return &Uploader{owners: make(map[nodeID]*owner), switching: make(map[nodeID]bool), changed: make(chan struct{}), files: make(map[filehash.Digest]*SharedFile), active: make(map[[identity.NodeIDSize]byte]bool), slots: slots, named: named, slotIdle: slotIdle, answerStall: answerStall}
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
	delete(u.sources, root)
	u.notify()
	u.waiting = slices.DeleteFunc(u.waiting, func(entry waitingUpload) bool { return entry.id.root == root })
}

// Holds reports whether the peer with this derived user hash holds a queue
// place or slot at this uploader, connected or not (§14.4).
func (u *Uploader) Holds(user [16]byte) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	for peer := range u.active {
		if identity.ED2KUserHash(peer) == user {
			return true
		}
	}
	for peer := range u.owners {
		if identity.ED2KUserHash(peer) == user {
			return true
		}
	}
	now := time.Now()
	for _, w := range u.waiting {
		if now.Before(w.expires) && identity.ED2KUserHash(w.id.peer) == user {
			return true
		}
	}
	return false
}

// recheckFor is the recheck told to a queued downloader at rank.
func recheckFor(rank uint32) time.Duration {
	if rank <= connectedRanks {
		return 0
	}
	return comeBack
}

func (u *Uploader) pruneLocked(now time.Time) {
	u.waiting = slices.DeleteFunc(u.waiting, func(entry waitingUpload) bool {
		return !now.Before(entry.expires) && u.owners[entry.id.peer] == nil
	})
}

func (u *Uploader) assign(id uploadID, address netip.Addr, now time.Time) (*SharedFile, uint32, wire.Error_Code) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.assignLocked(id, address, now)
}

func (u *Uploader) assignLocked(id uploadID, address netip.Addr, now time.Time) (*SharedFile, uint32, wire.Error_Code) {
	u.pruneLocked(now)
	file := u.files[id.root]
	if file == nil {
		return nil, 0, wire.Error_NOT_FOUND
	}
	if u.active[id.peer] {
		return nil, 0, wire.Error_BUSY
	}
	index := slices.IndexFunc(u.waiting, func(entry waitingUpload) bool { return entry.id.peer == id.peer })
	if index >= 0 && u.waiting[index].address != address {
		// A queued downloader may come back from another address or
		// family (§12.5); the new address must fit the address bounds.
		old := u.waiting[index].address
		u.waiting[index].address = netip.Addr{}
		if !u.queueAddressAllowed(address) {
			u.waiting[index].address = old
			return nil, 0, wire.Error_BUSY
		}
		u.waiting[index].address = address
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
		// An entry ahead that is offered no slot now leaves it to the
		// ones behind, as RunOffers does (review X32).
		if w.skip || !u.servableLocked(w, now) {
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
		u.waiting = append(u.waiting, waitingUpload{id: id, address: address})
	}
	rank := uint32(index + 1)
	u.waiting[index].expires = now.Add(recheckFor(rank) + entryGrace)
	return file, rank, wire.Error_UNKNOWN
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
		o.updateRelays(request)
		file, rank, err := u.attach(o, address, request.Brief, request.WantSources)
		if err != nil || file == nil {
			return err
		}
		o.noteHave(request.Have, file.Size())
		hold := false
		defer func() { u.detach(o, hold) }()
		defer func() {
			if o.read != nil {
				stream.CancelRead(0)
			}
		}()
		if rank > connectedRanks {
			return stream.Close()
		}
		if rank > 0 {
			file, err = u.wait(ctx, o, address.Addr(), file, rank)
			if err != nil || file == nil {
				return err
			}

			_ = stream.SetWriteDeadline(time.Now().Add(writeWait))
			if err := protocol.WriteFrame(stream, &wire.FileStatus{Rank: proto.Uint32(0), Have: append([]byte{}, file.have...)}, true); err != nil {
				// The downloader keeps its queue place (review X39).
				u.restorePlace(o)
				return err
			}
		}
		return u.serveFile(ctx, stream, file, id, address.Addr(), o, &hold)
	}
}

// blockRange is one outstanding range of a BlockRequest (§12.2).
type blockRange struct {
	offset uint64
	length uint32
}

// disk tracks reads of one stream that outlived diskTimeout, and the
// pieces cleared from this stream's have as unreadable, to be set again
// once readable (§12.2).
type disk struct {
	timeout  time.Duration
	inFlight atomic.Int32 // includes timed-out reads until the disk returns
	restored chan uint64  // pieces readable again
	mu       sync.Mutex
	cleared  map[uint64]blockRange // piece → a block of it that failed
	probing  map[uint64]bool
}

func newDisk(timeout time.Duration) *disk {
	return &disk{timeout: timeout, restored: make(chan uint64, 64)}
}

// diskRetry is how often pieces cleared as unreadable are read again; local
// policy (§12.2). A variable for tests.
var diskRetry = time.Minute

const probesPerRetry = 4

func (d *disk) clear(r blockRange) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cleared == nil {
		d.cleared, d.probing = make(map[uint64]blockRange), make(map[uint64]bool)
	}
	d.cleared[r.offset/filehash.PieceSize] = r
}

func (d *disk) restore(piece uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.cleared, piece)
}

// retry reads a block of some cleared pieces again in the background; a
// piece whose block reads and verifies is restored. A read after a read
// error shows it, as does a hung read that completes (§12.2).
func (d *disk) retry(file *SharedFile) {
	d.mu.Lock()
	defer d.mu.Unlock()
	started := 0
	for piece, r := range d.cleared {
		if started == probesPerRetry {
			return
		}
		if d.probing[piece] {
			continue
		}
		if !d.reserveRead() {
			return
		}
		d.probing[piece] = true
		started++
		go func() {
			_, ok := readReserved(file, r, d)
			d.mu.Lock()
			delete(d.probing, piece)
			d.mu.Unlock()
			if ok {
				d.push(piece)
			}
		}()
	}
}

func (d *disk) push(piece uint64) {
	select {
	case d.restored <- piece:
	default: // full: a later retry restores it
	}
}

// serveFile serves a slot. A reader runs one frame ahead of the blocks being
// sent, so ranges outstanding across BlockRequests are counted (§12.2) and
// a FileRequest or BadBlock is read between blocks.
func (u *Uploader) serveFile(ctx context.Context, stream *transport.Stream, file *SharedFile, id uploadID, address netip.Addr, o *owner, hold *bool) error {
	idle := time.NewTimer(u.slotIdle)
	defer idle.Stop()
	recent := make(map[uint64]time.Time)
	have := append([]byte{}, file.have...)
	var pending []blockRange
	lastHave := time.Now() // the granting FileStatus carried have
	dirty := false
	var haveDue <-chan time.Time
	reads := newDisk(diskTimeout)
	retry := time.NewTicker(diskRetry)
	defer retry.Stop()
	sendHave := func() error {
		lastHave, dirty, haveDue = time.Now(), false, nil
		_ = stream.SetWriteDeadline(time.Now().Add(time.Minute))
		return protocol.WriteFrame(stream, &wire.FileStatus{Have: slices.Clone(have)}, true)
	}
	if o.read == nil {
		o.read = readNext(stream)
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !u.current(o) {
			return stream.Close()
		}
		// Pieces readable again go out in a have update, at most once
		// per haveInterval (§12.5).
		for drained := false; !drained; {
			select {
			case piece := <-reads.restored:
				reads.restore(piece)
				for uint64(len(have)) <= piece/8 {
					have = append(have, 0xff)
				}
				have[piece/8] |= 1 << (piece % 8)
				dirty = true
			case <-retry.C:
				reads.retry(file)
			default:
				drained = true
			}
		}
		if dirty {
			if wait := haveInterval - time.Since(lastHave); wait <= 0 {
				if err := sendHave(); err != nil {
					return err
				}
			} else if haveDue == nil {
				haveDue = time.After(wait)
			}
		}
		var result readResult
		if len(pending) > 0 {
			select {
			case result = <-o.read:
			default:
				r := pending[0]
				pending = pending[1:]
				// The range is outstanding until its Block is sent (§12.2):
				// the 30 s without one start once it is handed over, not
				// before a slow read or write (review X30).
				served := func() {
					if len(pending) == 0 {
						idle.Reset(u.slotIdle)
					}
				}
				if u.turnOver(time.Since(o.turn.start), o.turn.bytes.Load()) {
					return u.rotate(stream, id, address)
				}
				if !hasPiece(have, r.offset) {
					if err := sendHave(); err != nil {
						return err
					}
					served()
					continue
				}
				block, ok := readVerified(file, r, reads)
				if !ok {
					piece := r.offset / filehash.PieceSize
					if piece/8 >= 512<<10 {
						return finishError(stream, wire.Error_DENIED)
					}
					for uint64(len(have)) <= piece/8 {
						have = append(have, 0xff)
					}
					have[piece/8] &^= 1 << (piece % 8)
					if err := sendHave(); err != nil {
						return err
					}
					served()
					continue
				}
				_ = stream.SetWriteDeadline(time.Now().Add(time.Minute))
				if err := protocol.WriteFrame(stream, &wire.Block{Offset: r.offset, Size: uint32(len(block))}, false); err != nil {
					return err
				}
				if err := u.sendBlock(stream, block); err != nil {
					return err
				}
				o.turn.bytes.Add(uint64(len(block)))
				remember(recent, r.offset)
				served()
				continue
			}
		} else {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-idle.C:
				return u.rotate(stream, id, address)
			case piece := <-reads.restored:
				reads.push(piece) // handled at the top of the loop
				continue
			case <-retry.C:
				reads.retry(file)
				continue
			case <-haveDue:
				haveDue = nil
				continue
			case result = <-o.read:
			}
		}
		o.read = nil
		if !u.current(o) {
			return stream.Close()
		}
		_ = stream.SetWriteDeadline(time.Now().Add(time.Minute))
		if result.err != nil {
			*hold = true
			if result.err == io.EOF {
				return stream.Close()
			}
			return result.err
		}
		frame := result.frame
		switch frame.Type {
		case protocol.TypeFileRequest:
			next := new(wire.FileRequest)
			if err := frame.Decode(next); err != nil || !o.updateRelays(next) {
				return u.refuse(stream, o, wire.Error_MALFORMED)
			}
			o.noteHave(next.Have, file.Size())
			if next.Done {
				return stream.Close()
			}
			if next.WantSources > 0 {
				if err := u.answerSources(stream, id, next.WantSources, time.Now()); err != nil {
					return err
				}
			}
		case protocol.TypeHashRequest:
			done, answered, err := u.sendProof(stream, frame, file, id, address, false)
			if done || err != nil {
				return err
			}
			if answered && len(pending) == 0 {
				// The 30 s without an outstanding range don't run while
				// a HashAnswer is owed or sent: they start anew once
				// its last byte is handed to QUIC; an Error restarts
				// nothing (§12.5).
				idle.Reset(u.slotIdle)
			}
		case protocol.TypeBlockRequest:
			request := new(wire.BlockRequest)
			if err := frame.Decode(request); err != nil || !validRanges(request, file.Size()) {
				return u.refuse(stream, o, wire.Error_MALFORMED)
			}
			for _, offset := range request.Offset {
				if slices.ContainsFunc(pending, func(r blockRange) bool { return r.offset == offset }) {
					return u.refuse(stream, o, wire.Error_MALFORMED)
				}
			}
			if len(pending)+len(request.Offset) > maxRanges {
				return u.refuse(stream, o, wire.Error_DENIED)
			}
			for i, offset := range request.Offset {
				pending = append(pending, blockRange{offset, request.Length[i]})
			}
			idle.Stop()
		case protocol.TypeBadBlock:
			report := new(wire.BadBlock)
			if err := frame.Decode(report); err != nil {
				return u.refuse(stream, o, wire.Error_MALFORMED)
			}
			u.report(file, id, report.Offset, recent, time.Now())
		case protocol.TypeError:
			return stream.Close()
		default:
			return finishError(stream, wire.Error_UNSUPPORTED)
		}
		o.read = readNext(stream)
	}
}

// Reserve before launching the goroutine. Concurrent probes share the
// same limit with foreground reads, even before their timers expire.
func (d *disk) reserveRead() bool {
	for {
		n := d.inFlight.Load()
		if n >= maxHungReads {
			return false
		}
		if d.inFlight.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

// readVerified reads and checks one block. A read not done within
// diskTimeout counts as unreadable; if it completes later with good data,
// the piece is offered again (§12.2: set again once readable). A block that
// fails is noted in reads for a later read, and in the file, whose offers
// wait while none of its pieces reads (§12.5).
func readVerified(file *SharedFile, r blockRange, reads *disk) ([]byte, bool) {
	piece := r.offset / filehash.PieceSize
	if !reads.reserveRead() {
		// Not read now: retried once the hung reads end.
		reads.clear(r)
		file.mark(piece, false)
		return nil, false
	}
	return readReserved(file, r, reads)
}

func readReserved(file *SharedFile, r blockRange, reads *disk) ([]byte, bool) {
	piece := r.offset / filehash.PieceSize
	done := make(chan []byte, 1)
	go func() {
		block := make([]byte, r.length)
		n, err := file.reader.ReadAt(block, int64(r.offset))
		if n != len(block) || err != nil && !errors.Is(err, io.EOF) ||
			file.tree.VerifyBlock(r.offset/filehash.BlockSize, block) != nil {
			block = nil
		}
		file.mark(piece, block != nil)
		reads.inFlight.Add(-1)
		done <- block
	}()
	timer := time.NewTimer(reads.timeout)
	defer timer.Stop()
	select {
	case block := <-done:
		if block == nil {
			reads.clear(r)
		}
		return block, block != nil
	case <-timer.C:
		reads.clear(r)
		file.mark(piece, false)
		go func() {
			block := <-done
			if block != nil {
				file.mark(piece, true) // may have raced the mark above
				reads.push(piece)
			}
		}()
		return nil, false
	}
}

func remember(recent map[uint64]time.Time, offset uint64) {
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
}

// refuse ends a slot's stream with an error; the queue entry is kept
// 30 min, as after a lost connection (§12.2). It goes to the end, skipped
// while others wait, as after a turn: the slot is lost by the downloader's
// own fault (review X27; the position is local policy, §12.5).
func (u *Uploader) refuse(stream *transport.Stream, o *owner, code wire.Error_Code) error {
	address, err := endpoint.UDP(o.session.RemoteAddr())
	if err == nil {
		u.requeue(o, address, time.Now().Add(entryGrace), true)
	}
	return finishError(stream, code)
}

// requeue puts a slot holder back at the end of the queue, or reports the
// rank of the entry it still has. A downloader losing its slot stays queued
// (§12.5): it was admitted already, so the queue and address bounds, which
// apply to new entries, don't refuse it (review X20). It exceeds them at
// most by the slot count.
func (u *Uploader) requeue(o *owner, ep netip.AddrPort, expires time.Time, skip bool) (uint32, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.owners[o.id.peer] != o {
		return 0, false
	}
	if i := slices.IndexFunc(u.waiting, func(w waitingUpload) bool { return w.id.peer == o.id.peer }); i >= 0 {
		if u.waiting[i].expires.Before(expires) {
			u.waiting[i].expires = expires
		}
		return uint32(i + 1), true
	}
	u.waiting = append(u.waiting, waitingUpload{id: o.id, address: ep.Addr(), expires: expires, session: o.session, endpoint: ep, skip: skip, relays4: o.relays4, relays6: o.relays6})
	return uint32(len(u.waiting)), true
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

// finishError ends a stream with an Error, within writeWait like every
// write of the uploader (review X38).
func finishError(stream *transport.Stream, code wire.Error_Code) error {
	_ = stream.SetWriteDeadline(time.Now().Add(writeWait))
	if err := protocol.WriteFrame(stream, &wire.Error{Code: code}, false); err != nil {
		return err
	}
	return stream.Close()
}

// throttlePiece is how much file data goes out, or comes in, at a time under
// the caller's speed limit.
const throttlePiece = 16 << 10

// sendBlock writes a block's data, in pieces when a speed limit may hold it
// up: each piece then has its own deadline.
func (u *Uploader) sendBlock(stream *transport.Stream, block []byte) error {
	if u.Throttle == nil {
		return writeBlock(stream, block)
	}
	for len(block) > 0 {
		piece := block[:min(len(block), throttlePiece)]
		u.Throttle(len(piece))
		_ = stream.SetWriteDeadline(time.Now().Add(time.Minute))
		if err := writeBlock(stream, piece); err != nil {
			return err
		}
		block = block[len(piece):]
	}
	return nil
}

func writeBlock(w io.Writer, block []byte) error {
	n, err := w.Write(block)
	if err == nil && n != len(block) {
		return io.ErrShortWrite
	}
	return err
}

// turnOver reports a turn to end: done, and somebody else waiting who can
// get the slot. Entries skipped after their own turn and those offered no
// more after two failed offers wait for nothing now (review X23, §12.5).
func (u *Uploader) turnOver(age time.Duration, sent uint64) bool {
	if age < time.Hour && (sent < 16<<20 || age < time.Minute) {
		return false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	now := time.Now()
	return slices.ContainsFunc(u.waiting, func(w waitingUpload) bool {
		return !w.skip && u.servableLocked(w, now)
	})
}

// servableLocked reports a queue entry that may get a slot now: not
// expired, offered no more after two failed offers, or waiting for a file
// gone or without a readable piece (§12.5). RunOffers, assignLocked and
// turnOver share it, so an entry one of them passes over doesn't hold a slot
// for another (review X23, X32). Entries skipped after their turn are
// handled by each caller.
func (u *Uploader) servableLocked(w waitingUpload, now time.Time) bool {
	if w.failures >= 2 || !now.Before(w.expires) && u.owners[w.id.peer] == nil {
		return false
	}
	file := u.files[w.id.root]
	return file != nil && file.readable()
}

// rotate takes the slot away: the downloader goes to the end of the queue,
// skipped while others wait, and comes back after comeBack unless offered a
// slot first (RunOffers offers skipped entries when slots stay free).
func (u *Uploader) rotate(stream *transport.Stream, id uploadID, address netip.Addr) error {
	u.mu.Lock()
	o := u.owners[id.peer]
	u.mu.Unlock()
	if o == nil || o.stream != stream {
		return stream.Close()
	}
	ep, _ := endpoint.UDP(o.session.RemoteAddr())
	if !ep.IsValid() {
		ep = netip.AddrPortFrom(address, 0)
	}
	rank, ok := u.requeue(o, ep, time.Now().Add(comeBack+entryGrace), true)
	if !ok {
		return stream.Close() // replaced by a newer stream meanwhile
	}
	_ = stream.SetWriteDeadline(time.Now().Add(time.Minute))
	if err := protocol.WriteFrame(stream, &wire.FileStatus{Rank: &rank, Recheck: proto.Uint32(uint32(comeBack / time.Second))}, false); err != nil {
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
