package transfer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/filehash"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

var (
	ErrSize        = errors.New("ed3k transfer: uploader claimed another file size")
	ErrBlockLayout = errors.New("ed3k transfer: invalid block framing")
)

// Internal outcomes of a FileStatus read while a Block or HashAnswer is
// awaited (§12.2, §12.5). Neither is a protocol fault.
var (
	errSlotLost = errors.New("ed3k transfer: upload slot taken away")
	errNotHeld  = errors.New("ed3k transfer: uploader does not hold the piece")
)

// Downloader timeouts (Protocol.md §12.4, §12.5, §15).
const (
	blockStall = 20 * time.Second // no new byte of an awaited Block
	hashStall  = 30 * time.Second // no new byte of an awaited HashAnswer
	hashLimit  = 10 * time.Minute // HashRequest failed in all
	queueStall = 31 * time.Minute // queued and connected: a ping comes every 30 min
	writeWait  = 30 * time.Second
)

type Queued struct {
	Rank    uint32
	Recheck time.Duration
}

func (*Queued) Error() string { return "ed3k transfer: uploader has queued this file" }

// Download writes only verified data to dst. The caller supplies the expected
// root and size. An error may leave a prefix of verified blocks in dst.
//
// Blocks are requested one at a time (one 256 KiB range per round trip), and
// in file order, so the final block, which proves the size (§12.3), is
// verified last: a hash failure here costs the sender the 4 h skip of an
// unproven size, never a strike. Assemble verifies the final block first.
func Download(ctx context.Context, session *protocol.Session, root filehash.Digest, size uint64, dst io.Writer) error {
	return (*Downloader)(nil).Download(ctx, session, root, size, dst)
}

func (d *Downloader) Download(ctx context.Context, session *protocol.Session, root filehash.Digest, size uint64, dst io.Writer) error {
	return d.download(ctx, session, root, size, &counted{w: dst}, nil, nil)
}

// errMoved ends a file stream whose connection lost to a duplicate (§4.6):
// the downloader opens it anew on the kept connection.
var errMoved = errors.New("ed3k transfer: file stream moved to the kept connection")

// counted is the sequential destination of a plain Download. It counts the
// verified bytes written, so a stream opened anew goes on where the last
// one stopped.
type counted struct {
	w        io.Writer
	n        uint64
	writeErr error
}

func (c *counted) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += uint64(n)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	c.writeErr = err
	return n, err
}

// download owns one source of a job for its whole queue life: a queue place
// with recheck above 0 is awaited here for a SlotOffer, and when Redial is
// set, the worker comes back by itself after the told recheck (§12.5). With
// first set it starts by taking that offer (the place's job ran without a
// worker). A file stream whose connection is superseded moves to the kept
// connection (§4.6). While a file stream is open the worker holds the
// uploader's turn: at most one file stream is open to an uploader, and
// files wanted from it are asked for in turn (§12.5, review X33).
func (d *Downloader) download(ctx context.Context, session *protocol.Session, root filehash.Digest, size uint64, dst *counted, job *assembly, first *offer) error {
	id := uploadID{session.PeerNodeID(), root}
	if !d.allowed(id, time.Now()) {
		if first != nil {
			_ = finishError(first.stream, wire.Error_DENIED)
			close(first.done)
		}
		return transport.ErrPeerDenied
	}
	var w *waiter
	if d != nil && job != nil {
		if w = d.register(id); w != nil {
			defer d.unregister(id, w)
		} else if first != nil {
			// Another worker took the place meanwhile; it has its own
			// stream or soon will.
			_ = first.stream.Close()
			close(first.done)
			return nil
		}
	}
	turn := &streamTurn{d: d, peer: id.peer, job: job}
	defer turn.drop()
	brief := false
	o := first
	var pinned *protocol.Session // a session Moved returned as is
	var place *Queued            // the place held, while awaited
	var comeBack time.Time       // when to come back to it
	for {
		var err error
		if o != nil {
			session = o.session
			err = d.takeOffer(ctx, id, o, size, dst, job, session != pinned, turn)
			o = nil
		} else {
			if err := turn.take(ctx, true); err != nil {
				return err
			}
			req := &wire.FileRequest{Root: root[:], Brief: brief}
			if d != nil && d.Source != nil {
				p := d.Source()
				req.Relays4, req.Relays6 = p.Relays4, p.Relays6
			}
			stream, oerr := session.OpenFile(ctx, req)
			if oerr != nil {
				return oerr
			}
			err = d.receive(ctx, session, stream, root, size, dst, job, session != pinned)
		}
		if errors.Is(err, errMoved) {
			// The turn stays: the old stream is open until the uploader
			// closes it after answering the new one (§12.5).
			next, merr := d.Moved(ctx, session)
			if merr != nil {
				return errors.Join(err, merr)
			}
			if next == nil || next.PeerNodeID() != id.peer {
				return errNoKept
			}
			if next == session {
				pinned = session
			}
			session, brief = next, true
			continue
		}
		turn.drop()
		var q *Queued
		switch {
		case errors.Is(err, errOfferBusy):
			// Our stream for another file is open to this uploader: it
			// gets the slot there (§12.5).
			if place == nil {
				return nil
			}
		case errors.As(err, &q):
			d.remember(id, q.Recheck)
			if w == nil || q.Recheck == 0 {
				return err
			}
			place, comeBack = q, time.Now().Add(q.Recheck)
		default:
			if err == nil {
				d.forget(id)
			}
			return err
		}
		o, err = d.await(ctx, w, place, comeBack)
		if o != nil {
			continue
		}
		if !errors.As(err, &q) {
			return err
		}
		place = nil
		// Come back after the told recheck (§12.5), over the same
		// connection when it is still up.
		if session.Context().Err() != nil {
			if d.Redial == nil {
				// Due now: the caller comes back.
				return &Queued{Rank: q.Rank}
			}
			next, rerr := d.Redial(ctx, session)
			if rerr != nil {
				return errors.Join(err, rerr)
			}
			if next == nil || next.PeerNodeID() != id.peer {
				return errors.Join(err, transport.ErrPeerDenied)
			}
			session = next
		}
		if !d.allowed(id, time.Now()) {
			return transport.ErrPeerDenied
		}
		brief = true
	}
}

// errNoKept: a moved file stream found no connection kept in place of the
// lost one (§4.6).
var errNoKept = errors.New("ed3k transfer: no connection kept in place of the lost one")

// errOfferBusy: a SlotOffer came while our file stream for another file
// was open to that uploader, so it closed unanswered (§12.5).
var errOfferBusy = errors.New("ed3k transfer: offer left for the open file stream")

// streamTurn is a worker's hold on an uploader's turn: at most one file
// stream of this downloader is open to an uploader (§12.5).
type streamTurn struct {
	job     *assembly
	d       *Downloader
	peer    nodeID
	release func()
}

// take gets the turn, waiting for it when wait is set; it is a no-op while
// held.
func (t *streamTurn) take(ctx context.Context, wait bool) error {
	if t.release != nil || t.d == nil {
		return nil
	}
	blocked := false
	for {
		t.d.mu.Lock()
		if t.d.streams == nil {
			t.d.streams = make(map[nodeID]chan struct{})
		}
		busy, held := t.d.streams[t.peer]
		if !held {
			free := make(chan struct{})
			t.d.streams[t.peer] = free
			t.d.mu.Unlock()
			t.release = func() {
				t.d.mu.Lock()
				delete(t.d.streams, t.peer)
				close(free)
				t.d.mu.Unlock()
			}
			return nil
		}
		t.d.mu.Unlock()
		if !wait {
			return errOfferBusy
		}
		if !blocked && t.job != nil {
			resume := t.job.blockTurn(t.peer)
			defer resume()
			blocked = true
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-busy:
		}
	}
}

func (t *streamTurn) drop() {
	if t.release != nil {
		t.release()
		t.release = nil
	}
}

// streamOpen reports a file stream of ours open to the peer.
func (d *Downloader) streamOpen(peer nodeID) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, open := d.streams[peer]
	return open
}

// source is the downloader's side of one file stream. Each read waits at
// most idle for a new byte (and never past hard), so a stall is a lack of
// progress rather than a slow transfer (§12.4, §12.5).
type source struct {
	ctx           context.Context
	stream        *transport.Stream
	mu            sync.Mutex
	idle          time.Duration
	hard          time.Time
	have          []byte
	rank, recheck uint32
	total         uint64
	closed        bool
	hashesBusy    time.Time       // a BUSY's retry_after on hash values
	hashCap       uint64          // the count to ask at most, after a BUSY with retry_after
	missing       map[uint64]bool // blocks whose values the source refused NOT_FOUND
	peer          nodeID
	throttle      func(int) // Downloader.Throttle
}

// readData reads a block's data, at the caller's speed limit.
func (s *source) readData(block []byte) error {
	if s.throttle == nil {
		_, err := io.ReadFull(s, block)
		return err
	}
	for len(block) > 0 {
		n, err := io.ReadFull(s, block[:min(len(block), throttlePiece)])
		if err != nil {
			return err
		}
		s.throttle(n)
		block = block[n:]
	}
	return nil
}

func (s *source) Read(p []byte) (int, error) {
	s.mu.Lock()
	if err := s.ctx.Err(); err != nil {
		s.mu.Unlock()
		return 0, err
	}
	deadline := time.Now().Add(s.idle)
	if !s.hard.IsZero() && s.hard.Before(deadline) {
		deadline = s.hard
	}
	_ = s.stream.SetReadDeadline(deadline)
	s.mu.Unlock()
	return s.stream.Read(p)
}

func (s *source) interrupt() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.stream.SetDeadline(time.Now())
}

func (s *source) write(m proto.Message) error {
	s.mu.Lock()
	if err := s.ctx.Err(); err != nil {
		s.mu.Unlock()
		return err
	}
	_ = s.stream.SetWriteDeadline(time.Now().Add(writeWait))
	s.mu.Unlock()
	return protocol.WriteFrame(s.stream, m, false)
}

// update applies a later FileStatus, whose absent fields are unchanged
// (§12.1), and reports whether it took the slot away. A ping is answered
// with an empty FileRequest, as is a slot taken away with recheck 0; a slot
// taken away with recheck above 0 is never answered (§12.2, §12.5).
func (s *source) update(st *wire.FileStatus) (bool, error) {
	if st.Recheck != nil {
		s.recheck = *st.Recheck
	}
	if st.Have != nil {
		s.have = st.Have
		s.missing = nil // a partial source may hold more values now
	}
	lost := false
	if st.Rank != nil {
		lost = s.rank == 0 && *st.Rank > 0
		s.rank = *st.Rank
	}
	reply := st.Ping && (s.rank == 0 || s.recheck == 0)
	if lost {
		reply = s.recheck == 0
	}
	if reply {
		return lost, s.write(&wire.FileRequest{})
	}
	return lost, nil
}

// next reads the answer awaited on the stream and handles every FileStatus
// arriving before it. pending is the offset of the awaited Block, or -1.
// A slot taken away voids the awaited Block; a HashAnswer is still awaited
// unless the stream is about to close (recheck above 0). A have update
// without the awaited piece voids the range (§12.2).
func (s *source) next(want proto.Message, pending int64) error {
	for {
		frame, err := protocol.ReadFrame(s)
		if err != nil {
			return err
		}
		if frame.Type != protocol.TypeFileStatus {
			if frame.Type == protocol.TypeBlock && protocol.TypeOf(want) != protocol.TypeBlock {
				return ErrBlockLayout
			}
			return decodeAnswer(frame, want)
		}
		status := new(wire.FileStatus)
		if err := frame.Decode(status); err != nil {
			return err
		}
		lost, err := s.update(status)
		if err != nil {
			return err
		}
		if lost && (pending >= 0 || s.recheck > 0) {
			return errSlotLost
		}
		if pending >= 0 && status.Have != nil && !hasPiece(s.have, uint64(pending)) {
			return errNotHeld
		}
	}
}

// awaitSlot waits on the open stream while queued with recheck 0. It returns
// once the slot is granted, or a Queued after a recheck above 0 closed the
// stream.
func (s *source) awaitSlot() error {
	s.idle = queueStall
	defer func() { s.idle = blockStall }()
	for s.rank != 0 {
		if s.recheck != 0 {
			return s.leave()
		}
		frame, err := protocol.ReadFrame(s)
		if err != nil {
			return err
		}
		if frame.Type != protocol.TypeFileStatus {
			if frame.Type == protocol.TypeBlock {
				return ErrBlockLayout
			}
			return decodeAnswer(frame, new(wire.FileStatus))
		}
		status := new(wire.FileStatus)
		if err := frame.Decode(status); err != nil {
			return err
		}
		if _, err := s.update(status); err != nil {
			return err
		}
	}
	return nil
}

// leave closes the stream after a FileStatus with recheck above 0. The queue
// place stays; it is no fault of the uploader.
func (s *source) leave() error {
	recheck := min(max(s.recheck, 1800), 14400)
	q := &Queued{Rank: s.rank, Recheck: time.Duration(recheck) * time.Second}
	if err := s.stream.Close(); err != nil {
		return err
	}
	s.closed = true
	s.idle = time.Minute
	_ = readEnd(s)
	return q
}

// superseded reports when the connection of session lost to a duplicate.
func (d *Downloader) superseded(session *protocol.Session) <-chan struct{} {
	if d == nil || d.Moved == nil {
		return nil
	}
	if d.lost != nil {
		return d.lost(session)
	}
	return session.Superseded()
}

func (d *Downloader) receive(ctx context.Context, session *protocol.Session, stream *transport.Stream, root filehash.Digest, size uint64, dst *counted, job *assembly, movable bool) error {
	parent := ctx
	if lost := d.superseded(session); movable && lost != nil {
		var cancel context.CancelCauseFunc
		ctx, cancel = context.WithCancelCause(ctx)
		defer cancel(nil)
		go func() {
			select {
			case <-lost:
				cancel(errMoved)
			case <-ctx.Done():
			}
		}()
	}
	src := &source{ctx: ctx, stream: stream, idle: time.Minute, peer: session.PeerNodeID()}
	if d != nil {
		src.throttle = d.Throttle
	}
	stop := context.AfterFunc(ctx, src.interrupt)
	err := d.transfer(src, session, root, size, dst, job)
	stop()
	var q *Queued
	// A local write can fail while the connection moves. Replaying a
	// partially written block on a sequential destination would duplicate bytes.
	if dst != nil && dst.writeErr != nil {
		err = dst.writeErr
	} else if err != nil && parent.Err() == nil && errors.Is(context.Cause(ctx), errMoved) && !errors.As(err, &q) {
		// The uploader closes the old stream once it answered the new
		// one's first FileRequest (§4.6, §12.5): not reset here, only
		// read to its end (review X34).
		go drainReplaced(stream)
		return errMoved
	}
	stream.CancelRead(0)
	if !src.closed {
		stream.CancelWrite(0)
	}
	if err != nil && !errors.As(err, &q) && src.rank > 0 {
		// A place told to stay connected is kept 30 min after its
		// connection ends (§12.5, review X36).
		d.remember(uploadID{src.peer, root}, 0)
	}
	return err
}

// replacedWait bounds the wait for the uploader to close a replaced
// stream: a losing connection is closed 60 s after it lost (§4.6).
const replacedWait = time.Minute

// drainReplaced reads a stream replaced by a move until the uploader closes
// it, discarding what comes (a Block cut short is no fault, §12.5), then
// closes this side too.
func drainReplaced(stream *transport.Stream) {
	_ = stream.SetReadDeadline(time.Now().Add(replacedWait))
	if _, err := io.Copy(io.Discard, stream); err == nil {
		_ = stream.Close()
		return
	}
	stream.CancelRead(0)
	stream.CancelWrite(0)
}

func (d *Downloader) transfer(src *source, session *protocol.Session, root filehash.Digest, size uint64, dst *counted, job *assembly) error {
	stream := src.stream
	status := new(wire.FileStatus)
	if err := readMessage(src, status); err != nil {
		return err
	}
	if status.Size != size {
		return ErrSize
	}
	if status.Rank == nil || status.Have == nil || status.Recheck == nil {
		return ErrBlockLayout
	}
	src.have, src.rank, src.recheck = status.Have, *status.Rank, *status.Recheck
	if err := src.awaitSlot(); err != nil {
		return err
	}
	src.idle = blockStall
	if size == 0 {
		if err := filehash.VerifySmall(root, size, nil); err != nil {
			return err
		}
	} else if err := downloadBlocks(src, root, size, dst, job); err != nil {
		var q *Queued
		if errors.As(err, &q) {
			return err
		}
		var bad *badBlock
		failed := errors.As(err, &bad)
		provenBad := failed && job.sizeProven()
		if provenBad {
			if writeErr := src.write(&wire.BadBlock{Offset: bad.offset}); writeErr == nil {
				src.closed = stream.Close() == nil
			}
		}
		if failed && !provenBad && job != nil {
			// Under an unproven size the tentative values go, and their
			// sources are not used for this file for 4 h either; a size
			// to retry with is the caller's (§12.3, review X40).
			for _, peer := range job.hashes.drop() {
				job.exclude(peer)
				if peer != src.peer {
					d.skip(uploadID{peer, root})
				}
			}
		}
		if failed || errors.Is(err, filehash.ErrProof) || errors.Is(err, ErrBlockLayout) {
			return errors.Join(err, d.fault(session, root, provenBad))
		}
		if errors.Is(err, ErrIncomplete) && src.ctx.Err() == nil {
			// This source cannot give the rest: release the place
			// instead of resetting (§12.1, §12.4).
			src.finish()
		}
		return err
	}
	if dst != nil && dst.n != size {
		return io.ErrShortWrite
	}
	// The file is verified: nothing the uploader sends after done can
	// fail it, e.g. a ping or have update crossing it (§12.1).
	src.finish()
	return nil
}

// finish sends FileRequest{done}, closes the stream and reads what the
// uploader still sends until it closes too, ignoring it.
func (s *source) finish() {
	if err := s.write(&wire.FileRequest{Done: true}); err != nil {
		return
	}
	if s.stream.Close() != nil {
		return
	}
	s.closed = true
	s.idle, s.hard = time.Minute, time.Time{}
	for {
		frame, err := protocol.ReadFrame(s)
		if err != nil {
			return
		}
		if frame.Type == protocol.TypeBlock {
			return // its bytes follow outside the frame
		}
	}
}

func readEnd(r io.Reader) error {
	var trailing [1]byte
	n, err := io.ReadFull(r, trailing[:])
	if n != 0 {
		return ErrBlockLayout
	}
	if err == io.EOF {
		return nil
	}
	return err
}

type badBlock struct {
	offset uint64
	cause  error
}

func (b *badBlock) Error() string { return b.cause.Error() }
func (b *badBlock) Unwrap() error { return b.cause }

// hashBatch is the count of a HashRequest: what a queued downloader may ask
// (§12.4), 32 KiB of values, so even a slow slot answers it well within the
// 30 s without progress, and each request ties up little of the uploader's
// per-file budget. A downloader asks for more in several requests.
const hashBatch = filehash.MaxQueuedHashCount

// rangeCache keeps verified hash ranges and the source of each. A job
// shares one among its sources: values verified under the root serve every
// source's blocks, so values one source refuses come from another (§12.4).
type rangeCache struct {
	mu   sync.Mutex
	tail cachedRange // holds the final block
	list []cachedRange
	// sources of values added since the last drop: all gave values
	// under the tentative size (§12.3)
	sources map[nodeID]bool
}

type cachedRange struct {
	v    *filehash.VerifiedRange
	from nodeID
}

const cachedRanges = 64

func (c *rangeCache) lookup(pos uint64) *cachedRange {
	if c.tail.v.Covers(pos) {
		return &c.tail
	}
	for i := range c.list {
		if c.list[i].v.Covers(pos) {
			return &c.list[i]
		}
	}
	return nil
}

func (c *rangeCache) find(pos uint64) *filehash.VerifiedRange {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r := c.lookup(pos); r != nil {
		return r.v
	}
	return nil
}

func (c *rangeCache) add(v *filehash.VerifiedRange, total uint64, from nodeID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sources == nil {
		c.sources = make(map[nodeID]bool)
	}
	c.sources[from] = true
	if v.Covers(total - 1) {
		c.tail = cachedRange{v, from}
		return
	}
	if len(c.list) >= cachedRanges {
		c.list = c.list[1:]
	}
	c.list = append(c.list, cachedRange{v, from})
}

// drop forgets every value, as for a size found unproven (§12.3), and
// returns the sources that gave values under it.
func (c *rangeCache) drop() []nodeID {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []nodeID
	for peer := range c.sources {
		out = append(out, peer)
	}
	c.tail, c.list, c.sources = cachedRange{}, nil, nil
	return out
}

// hashRefused: the source refused values for a single block, BUSY or
// NOT_FOUND, after lower counts, or values for several with a BUSY whose
// retry_after says when they fit (§12.4). No fault; the stream stays open.
type hashRefused struct {
	code  wire.Error_Code
	retry time.Duration
}

func (h *hashRefused) Error() string { return "ed3k transfer: source refused hash values" }

// errExcluded ends a job's source whose hash values were dropped with an
// unproven size (§12.3).
var errExcluded = fmt.Errorf("%w: hash values under an unproven size dropped", ErrIncomplete)

// What became of one block at one source.
type outcome int

const (
	fetched         outcome = iota // received and verified from this source
	present                        // verified already: done in the job or in dst
	notHeld                        // the source doesn't hold its piece now
	valuesLater                    // the source refused its values until src.hashesBusy
	valuesElsewhere                // the source doesn't hold its values (NOT_FOUND)
	claimed                        // another worker of the job fetches it
	unwanted                       // the storage does not want it now (Chooser)
)

func downloadBlocks(src *source, root filehash.Digest, size uint64, dst *counted, job *assembly) error {
	total := 1 + (size-1)/filehash.BlockSize
	src.total = total
	cache := &rangeCache{}
	if job != nil {
		cache = &job.hashes
	}
	if job == nil {
		// A stream opened anew goes on after the blocks written.
		start := uint64(0)
		if dst != nil {
			start = min(dst.n/filehash.BlockSize, total)
		}
		for pos := start; pos < total; pos++ {
			if o, err := src.fetch(root, size, pos, cache, dst, nil); err != nil {
				return err
			} else if o != fetched && o != present {
				return ErrIncomplete
			}
		}
		return nil
	}
	// A job sweeps the blocks, verifying the final one first when possible:
	// this establishes the size before attributing corruption to any
	// sender (§12.3). Blocks skipped for now are swept again while the
	// source may still give them: values refused BUSY after the told
	// retry_after, blocks another worker holds or whose values another
	// source may bring once something changes. The worker ends, and sends
	// done, once the job is complete or the source can give nothing more
	// (review X31).
	for {
		if job.excluded(src.peer) {
			return errExcluded
		}
		wake := job.watch()
		progress, again, missing := false, false, false
		for step := uint64(0); step < total; step++ {
			if err := src.ctx.Err(); err != nil {
				return err
			}
			o, err := src.fetch(root, size, (step+total-1)%total, cache, nil, job)
			if err != nil {
				return err
			}
			switch o {
			case fetched:
				progress = true
			case valuesLater, claimed:
				again = true
			case valuesElsewhere, unwanted:
				missing = true
			}
		}
		if job.complete() {
			return nil
		}
		if progress {
			continue
		}
		if !again {
			if !missing {
				return nil
			}
			// With only NOT_FOUND left, waiting is useful only while another
			// worker can still supply values. BUSY and claimed blocks have their
			// own wakeup and must not count as stalled.
			if !job.waitForValues(wake) {
				return nil
			}
			err := src.wait(time.Now().Add(time.Hour), wake)
			job.endWait(wake)
			if err != nil {
				return err
			}
			continue
		}
		until := time.Now().Add(time.Hour)
		if src.hashesBusy.After(time.Now()) {
			until = src.hashesBusy
		}
		if err := src.wait(until, wake); err != nil {
			return err
		}
	}
}

// fetch gets block pos from the source when it can: its hash values from
// the cache or the source, then the block itself. A plain download (job
// nil) waits out a short BUSY here.
func (src *source) fetch(root filehash.Digest, size, pos uint64, cache *rangeCache, dst *counted, job *assembly) (outcome, error) {
	total := src.total
	batch := uint64(hashBatch)
	if len(src.have) > 0 {
		batch = filehash.PieceSize / filehash.BlockSize
	}
	for {
		if err := src.ctx.Err(); err != nil {
			return 0, err
		}
		if !hasPiece(src.have, pos*filehash.BlockSize) {
			return notHeld, nil
		}
		if job != nil && job.isDone(pos) {
			return present, nil
		}
		if job != nil {
			if c, ok := job.dst.(Chooser); ok && !c.Wants(int64(pos*filehash.BlockSize), int(min(size-pos*filehash.BlockSize, filehash.BlockSize))) {
				return unwanted, nil
			}
		}
		var verified *filehash.VerifiedRange
		if total > 1 {
			verified = cache.find(pos)
		}
		if total > 1 && verified == nil {
			if src.missing[pos] {
				return valuesElsewhere, nil
			}
			if wait := time.Until(src.hashesBusy); wait > 0 {
				if job != nil {
					return valuesLater, nil // not asked again before retry_after
				}
				if err := src.pause(wait); err != nil {
					return 0, err
				}
				continue
			}
			first := pos / batch * batch
			count := min(total-first, batch)
			if src.hashCap > 0 && count > src.hashCap {
				first, count = pos, min(src.hashCap, total-pos)
			}
			v, err := src.hashes(root, size, pos, first, count)
			if errors.Is(err, errSlotLost) {
				return 0, src.leave()
			}
			var refused *hashRefused
			if errors.As(err, &refused) {
				if refused.code == wire.Error_NOT_FOUND {
					// Other sources give these values (§12.4).
					if job == nil {
						return 0, ErrIncomplete
					}
					if src.missing == nil {
						src.missing = make(map[uint64]bool)
					}
					src.missing[pos] = true
					return valuesElsewhere, nil
				}
				// BUSY: not asked again sooner than its retry_after; 0
				// is no hint, 60 s (§5.6).
				wait := refused.retry
				if wait == 0 {
					wait = time.Minute
				}
				src.hashesBusy = time.Now().Add(wait)
				if job == nil && (refused.retry == 0 || refused.retry > time.Minute) {
					return 0, ErrIncomplete
				}
				continue
			}
			if err != nil {
				return 0, err
			}
			cache.add(v, total, src.peer)
			verified = v
		}
		if src.rank != 0 {
			// The slot went while hashes were awaited (recheck 0).
			if err := src.awaitSlot(); err != nil {
				return 0, err
			}
			continue
		}
		if job != nil && !job.claim(pos) {
			return claimed, nil
		}
		err := readBlock(src, root, size, pos, verified, dst, job)
		if job != nil {
			job.finish(pos, err == nil)
		}
		switch {
		case err == nil:
			return fetched, nil
		case errors.Is(err, ErrUnwanted):
			return unwanted, nil
		case errors.Is(err, errNotHeld):
			return notHeld, nil
		case errors.Is(err, errSlotLost):
			if src.recheck > 0 {
				return 0, src.leave()
			}
			if err := src.awaitSlot(); err != nil {
				return 0, err
			}
		default:
			return 0, err
		}
	}
}

// pause waits before asking a refused value again, when the BUSY told when
// it would fit (§12.4), answering what the uploader sends meanwhile.
func (s *source) pause(d time.Duration) error {
	return s.wait(time.Now().Add(d), nil)
}

// wait reads the stream until until, wake, or a have update, answering a
// ping meanwhile (§12.5): a wait never leaves a FileStatus unread. A slot
// taken away with recheck above 0 ends the stream with a Queued.
func (s *source) wait(until time.Time, wake <-chan struct{}) error {
	for {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		select {
		case <-wake:
			return nil
		default:
		}
		if !time.Now().Before(until) {
			return nil
		}
		b, err := s.peek(until, wake)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			return err
		}
		frame, err := protocol.ReadFrame(io.MultiReader(bytes.NewReader(b), s))
		if err != nil {
			return err
		}
		switch frame.Type {
		case protocol.TypeFileStatus:
		case protocol.TypeError:
			return decodeAnswer(frame, new(wire.FileStatus))
		default:
			return ErrBlockLayout // nothing was asked
		}
		status := new(wire.FileStatus)
		if err := frame.Decode(status); err != nil {
			return err
		}
		if _, err := s.update(status); err != nil {
			return err
		}
		if s.rank != 0 && s.recheck > 0 {
			return s.leave()
		}
		if status.Have != nil {
			return nil
		}
	}
}

// peek reads the first byte of the next frame, waiting until until or
// wake. A wake sets the read deadline before peek returns, so it never
// cuts a later read short.
func (s *source) peek(until time.Time, wake <-chan struct{}) ([]byte, error) {
	s.mu.Lock()
	if err := s.ctx.Err(); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	_ = s.stream.SetReadDeadline(until)
	s.mu.Unlock()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-wake:
			s.mu.Lock()
			_ = s.stream.SetReadDeadline(time.Now())
			s.mu.Unlock()
		case <-stop:
		}
	}()
	defer func() { close(stop); <-stopped }()
	b := make([]byte, 1)
	for {
		n, err := s.stream.Read(b)
		if n == 1 {
			return b, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// hashes fetches and verifies values for a range holding pos. A NOT_FOUND,
// or a BUSY saying a lower count fits at once (retry_after 0), is asked
// again with half the count, from pos on. A BUSY with a retry_after is not
// asked again sooner (§5.6): the next request after it asks half the count.
// Refused for pos alone, the values come from elsewhere (§12.4).
func (s *source) hashes(root filehash.Digest, size, pos, first, count uint64) (*filehash.VerifiedRange, error) {
	for {
		if err := s.write(&wire.HashRequest{First: first, Count: uint32(count)}); err != nil {
			return nil, err
		}
		s.idle, s.hard = hashStall, time.Now().Add(hashLimit)
		answer := new(wire.HashAnswer)
		err := s.next(answer, -1)
		s.idle, s.hard = blockStall, time.Time{}
		var remote *protocol.RemoteError
		if errors.As(err, &remote) && (remote.Code == wire.Error_BUSY || remote.Code == wire.Error_NOT_FOUND) {
			if count > 1 && (remote.Code == wire.Error_NOT_FOUND || remote.RetryAfter == 0) {
				first, count = pos, max(1, min(count/2, s.total-pos))
				continue
			}
			if count > 1 {
				s.hashCap = max(1, count/2)
			}
			return nil, &hashRefused{remote.Code, remote.RetryAfter}
		}
		if err != nil {
			return nil, err
		}
		return filehash.VerifyProof(root, size, first, uint32(count), answer)
	}
}

func hasPiece(bitmap []byte, offset uint64) bool {
	piece := offset / filehash.PieceSize
	return piece/8 >= uint64(len(bitmap)) || bitmap[piece/8]&(1<<(piece%8)) != 0
}

func readBlock(src *source, root filehash.Digest, size, pos uint64, verified *filehash.VerifiedRange, dst *counted, job *assembly) error {
	offset := pos * filehash.BlockSize
	verify := func(data []byte) error {
		if verified == nil {
			return filehash.VerifySmall(root, size, data)
		}
		return verified.VerifyBlock(pos, data)
	}
	length := uint32(min(size-offset, filehash.BlockSize))
	if job != nil {
		buf := make([]byte, length)
		if n, _ := job.dst.ReadAt(buf, int64(offset)); n == len(buf) && verify(buf) == nil {
			if c, ok := job.dst.(Chooser); ok {
				c.Checked(int64(offset), len(buf))
			}
			return nil
		}
		if job.legacy != nil {
			if n, _ := job.legacy.ReadAt(buf, int64(offset)); n == len(buf) && verify(buf) == nil {
				return job.write(buf, offset)
			}
		}
	}
	if err := src.write(&wire.BlockRequest{Offset: []uint64{offset}, Length: []uint32{length}}); err != nil {
		return err
	}
	msg := new(wire.Block)
	if err := src.next(msg, int64(offset)); err != nil {
		return err
	}
	if msg.Offset != offset || msg.Size == 0 || msg.Size > filehash.BlockSize ||
		(msg.Plain == 0 && msg.Size != length || msg.Plain != 0 && msg.Plain != length) {
		return ErrBlockLayout
	}
	block := make([]byte, msg.Size)
	if err := src.readData(block); err != nil {
		return err
	}
	if msg.Plain != 0 {
		var err error
		block, err = protocol.DecodeBlock(block, int(msg.Plain))
		if err != nil {
			return ErrBlockLayout
		}
	}
	if err := verify(block); err != nil {
		return &badBlock{offset, err}
	}
	if job != nil {
		return job.write(block, offset)
	}
	return writeBlock(dst, block)
}

func readMessage(stream io.Reader, want proto.Message) error {
	frame, err := protocol.ReadFrame(stream)
	if err != nil {
		return err
	}
	return decodeAnswer(frame, want)
}

func decodeAnswer(frame protocol.Frame, want proto.Message) error {
	if frame.Type != protocol.TypeError {
		return frame.Decode(want)
	}
	remote := new(wire.Error)
	if err := frame.Decode(remote); err != nil {
		return err
	}
	code := remote.Code
	if code < wire.Error_UNKNOWN || code > wire.Error_DENIED {
		code = wire.Error_UNKNOWN
	}
	return &protocol.RemoteError{Code: code, RetryAfter: time.Duration(min(remote.RetryAfter, 86400)) * time.Second}
}
