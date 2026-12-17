package transfer

import (
	"context"
	"errors"
	"io"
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
	return d.download(ctx, session, root, size, dst, nil)
}

// download owns one source of a job for its whole queue life: a queue place
// with recheck above 0 is awaited here for a SlotOffer, and when Redial is
// set, the worker comes back by itself after the told recheck (§12.5).
func (d *Downloader) download(ctx context.Context, session *protocol.Session, root filehash.Digest, size uint64, dst io.Writer, job *assembly) error {
	id := uploadID{session.PeerNodeID(), root}
	if !d.allowed(id, time.Now()) {
		return transport.ErrPeerDenied
	}
	var w *waiter
	if d != nil && job != nil {
		if w = d.register(id); w != nil {
			defer d.unregister(id, w)
		}
	}
	brief := false
	for {
		req := &wire.FileRequest{Root: root[:], Brief: brief}
		if d != nil && d.Source != nil {
			p := d.Source()
			req.Relays4, req.Relays6 = p.Relays4, p.Relays6
		}
		stream, err := session.OpenFile(ctx, req)
		if err != nil {
			return err
		}
		err = d.receive(ctx, session, stream, root, size, dst, job)
		for {
			var q *Queued
			if !errors.As(err, &q) {
				if err == nil {
					d.forget(id)
				}
				return err
			}
			d.remember(id, q.Recheck)
			if w == nil || q.Recheck == 0 {
				return err
			}
			var o *offer
			o, err = d.await(ctx, w, q)
			if o == nil {
				break
			}
			err = d.takeOffer(ctx, id, o, size, job)
		}
		var q *Queued
		if !errors.As(err, &q) {
			return err
		}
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

func (d *Downloader) receive(ctx context.Context, session *protocol.Session, stream *transport.Stream, root filehash.Digest, size uint64, dst io.Writer, job *assembly) error {
	src := &source{ctx: ctx, stream: stream, idle: time.Minute}
	defer stream.CancelRead(0)
	defer func() {
		if !src.closed {
			stream.CancelWrite(0)
		}
	}()
	stop := context.AfterFunc(ctx, src.interrupt)
	defer stop()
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
		if failed || errors.Is(err, filehash.ErrProof) || errors.Is(err, ErrBlockLayout) {
			return errors.Join(err, d.fault(session, root, provenBad))
		}
		return err
	}
	if err := src.write(&wire.FileRequest{Done: true}); err != nil {
		return err
	}
	if err := stream.Close(); err != nil {
		return err
	}
	src.closed = true
	src.idle = time.Minute
	return readEnd(src)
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

func downloadBlocks(src *source, root filehash.Digest, size uint64, dst io.Writer, job *assembly) error {
	total := 1 + (size-1)/filehash.BlockSize
	src.total = total
	// Random-access jobs verify the final block first when possible. This
	// establishes the size before attributing corruption to any sender.
	batch := uint64(filehash.MaxHashCount)
	if len(src.have) > 0 {
		batch = filehash.PieceSize / filehash.BlockSize
	}
	var tail, current *filehash.VerifiedRange
	for step := uint64(0); step < total; {
		pos := step
		if job != nil {
			pos = (step + total - 1) % total
		}
		if err := src.ctx.Err(); err != nil {
			return err
		}
		offset := pos * filehash.BlockSize
		if !hasPiece(src.have, offset) {
			if job != nil {
				step++
				continue
			}
			return ErrIncomplete
		}
		var verified *filehash.VerifiedRange
		if total > 1 {
			switch {
			case tail.Covers(pos):
				verified = tail
			case current.Covers(pos):
				verified = current
			default:
				first := pos / batch * batch
				v, err := src.hashes(root, size, pos, first, min(total-first, batch))
				if errors.Is(err, errSlotLost) {
					return src.leave()
				}
				if err != nil {
					return err
				}
				if job != nil && step == 0 {
					tail = v
				} else {
					current = v
				}
				verified = v
			}
		}
		if src.rank != 0 {
			// The slot went while hashes were awaited (recheck 0).
			if err := src.awaitSlot(); err != nil {
				return err
			}
			continue
		}
		if job != nil && !job.claim(pos) {
			step++
			continue
		}
		err := readBlock(src, root, size, pos, verified, dst, job)
		if job != nil {
			job.finish(pos, err == nil)
		}
		switch {
		case err == nil:
			step++
		case errors.Is(err, errNotHeld):
			if job == nil {
				return ErrIncomplete
			}
			step++
		case errors.Is(err, errSlotLost):
			if src.recheck > 0 {
				return src.leave()
			}
			if err := src.awaitSlot(); err != nil {
				return err
			}
		default:
			return err
		}
	}
	return nil
}

// hashes fetches and verifies values for a range holding pos. A BUSY that
// says a lower count fits at once is retried with half the count (§12.4).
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
		if errors.As(err, &remote) && remote.Code == wire.Error_BUSY && remote.RetryAfter == 0 && count > 1 {
			first, count = pos, max(1, min(count/2, s.total-pos))
			continue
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

func readBlock(src *source, root filehash.Digest, size, pos uint64, verified *filehash.VerifiedRange, dst io.Writer, job *assembly) error {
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
	if _, err := io.ReadFull(src, block); err != nil {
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
