package transfer

import (
	"context"
	"errors"
	"io"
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

type Queued struct {
	Rank    uint32
	Recheck time.Duration
}

func (*Queued) Error() string { return "ed3k transfer: uploader has queued this file" }

// Download writes only verified data to dst. The caller supplies the expected
// root and size. An error may leave a prefix of verified blocks in dst.
func Download(ctx context.Context, session *protocol.Session, root filehash.Digest, size uint64, dst io.Writer) error {
	return (*Downloader)(nil).Download(ctx, session, root, size, dst)
}

func (d *Downloader) Download(ctx context.Context, session *protocol.Session, root filehash.Digest, size uint64, dst io.Writer) error {
	return d.download(ctx, session, root, size, dst, nil)
}

func (d *Downloader) download(ctx context.Context, session *protocol.Session, root filehash.Digest, size uint64, dst io.Writer, job *assembly) error {
	if !d.allowed(uploadID{session.PeerNodeID(), root}, time.Now()) {
		return transport.ErrPeerDenied
	}
	req := &wire.FileRequest{Root: root[:]}
	if d != nil && d.Source != nil {
		p := d.Source()
		req.Relays4, req.Relays6 = p.Relays4, p.Relays6
	}
	stream, err := session.OpenFile(ctx, req)
	if err != nil {
		return err
	}
	err = d.receive(ctx, session, stream, root, size, dst, job)
	var q *Queued
	if d != nil && job != nil && errors.As(err, &q) && q.Recheck > 0 {
		return d.await(ctx, uploadID{session.PeerNodeID(), root}, q, size, job)
	}
	return err
}

func (d *Downloader) receive(ctx context.Context, session *protocol.Session, stream *transport.Stream, root filehash.Digest, size uint64, dst io.Writer, job *assembly) error {
	defer stream.CancelRead(0)
	closed := false
	defer func() {
		if !closed {
			stream.CancelWrite(0)
		}
	}()
	_ = stream.SetDeadline(time.Now().Add(time.Minute))
	stop := context.AfterFunc(ctx, func() { _ = stream.SetDeadline(time.Now()) })
	defer stop()
	status := new(wire.FileStatus)
	if err := readMessage(stream, status); err != nil {
		return err
	}
	if status.Size != size {
		return ErrSize
	}
	if status.Rank == nil || status.Have == nil || status.Recheck == nil {
		return ErrBlockLayout
	}
	for *status.Rank != 0 && *status.Recheck == 0 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_ = stream.SetDeadline(time.Now().Add(31 * time.Minute))
		if ctx.Err() != nil {
			return ctx.Err()
		}
		update := new(wire.FileStatus)
		if err := readMessage(stream, update); err != nil {
			return err
		}
		if update.Ping {
			if err := protocol.WriteFrame(stream, &wire.FileRequest{}, false); err != nil {
				return err
			}
		}
		if update.Have != nil {
			status.Have = update.Have
		}
		if update.Recheck != nil {
			status.Recheck = update.Recheck
		}
		if update.Rank != nil {
			status.Rank = update.Rank
		}
	}
	if *status.Rank != 0 {
		recheck := *status.Recheck
		if recheck != 0 {
			recheck = min(max(recheck, 1800), 14400)
			if err := stream.Close(); err != nil {
				return err
			}
			closed = true
			if err := readEnd(stream); err != nil {
				return err
			}
		}
		return &Queued{Rank: *status.Rank, Recheck: time.Duration(recheck) * time.Second}
	}
	if size == 0 {
		if err := filehash.VerifySmall(root, size, nil); err != nil {
			return err
		}
	} else if err := downloadBlocks(ctx, stream, root, size, status.Have, dst, job); err != nil {
		var bad *badBlock
		failed := errors.As(err, &bad)
		provenBad := failed && job.sizeProven()
		if provenBad {
			if writeErr := protocol.WriteFrame(stream, &wire.BadBlock{Offset: bad.offset}, false); writeErr == nil {
				closed = stream.Close() == nil
			}
		}
		if failed || errors.Is(err, filehash.ErrProof) || errors.Is(err, ErrBlockLayout) {
			return errors.Join(err, d.fault(session, root, provenBad))
		}
		return err
	}
	if err := protocol.WriteFrame(stream, &wire.FileRequest{Done: true}, false); err != nil {
		return err
	}
	if err := stream.Close(); err != nil {
		return err
	}
	closed = true
	return readEnd(stream)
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

func downloadBlocks(ctx context.Context, stream *transport.Stream, root filehash.Digest, size uint64, bitmap []byte, dst io.Writer, job *assembly) error {
	total := 1 + (size-1)/filehash.BlockSize
	var verified *filehash.VerifiedRange
	// Random-access jobs verify the final block first when possible. This
	// establishes the size before attributing corruption to any sender.
	var first uint64
	batch := uint64(filehash.MaxHashCount)
	if len(bitmap) > 0 {
		batch = filehash.PieceSize / filehash.BlockSize
	}
	var tail *filehash.VerifiedRange
	for step := uint64(0); step < total; step++ {
		pos := step
		if job != nil {
			pos = (step + total - 1) % total
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_ = stream.SetDeadline(time.Now().Add(time.Minute))
		if ctx.Err() != nil {
			return ctx.Err()
		}
		offset := pos * filehash.BlockSize
		if !hasPiece(bitmap, offset) {
			if job != nil {
				continue
			}
			return ErrIncomplete
		}
		if total > 1 && (verified == nil || pos < first || pos-first >= batch) {
			if tail != nil && pos/batch == (total-1)/batch {
				verified = tail
				first = pos / batch * batch
			} else {
				first = pos / batch * batch
				_ = stream.SetDeadline(time.Now().Add(30 * time.Second))
				if ctx.Err() != nil {
					return ctx.Err()
				}
				count := uint32(min(total-first, batch))
				if err := protocol.WriteFrame(stream, &wire.HashRequest{First: first, Count: count}, false); err != nil {
					return err
				}
				proof := new(wire.HashAnswer)
				if err := readMessage(stream, proof); err != nil {
					return err
				}
				var err error
				verified, err = filehash.VerifyProof(root, size, first, count, proof)
				if err != nil {
					return err
				}
				if job != nil && step == 0 {
					tail = verified
				}
			}
		}
		_ = stream.SetDeadline(time.Now().Add(time.Minute))
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if job != nil && !job.claim(pos) {
			continue
		}
		err := readBlock(stream, root, size, pos, verified, dst, job)
		if job != nil {
			job.finish(pos, err == nil)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func hasPiece(bitmap []byte, offset uint64) bool {
	piece := offset / filehash.PieceSize
	return piece/8 >= uint64(len(bitmap)) || bitmap[piece/8]&(1<<(piece%8)) != 0
}

func readBlock(stream *transport.Stream, root filehash.Digest, size, pos uint64, verified *filehash.VerifiedRange, dst io.Writer, job *assembly) error {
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
	if err := protocol.WriteFrame(stream, &wire.BlockRequest{Offset: []uint64{offset}, Length: []uint32{length}}, false); err != nil {
		return err
	}
	msg := new(wire.Block)
	if err := readMessage(stream, msg); err != nil {
		return err
	}
	if msg.Offset != offset || msg.Size == 0 || msg.Size > filehash.BlockSize ||
		(msg.Plain == 0 && msg.Size != length || msg.Plain != 0 && msg.Plain != length) {
		return ErrBlockLayout
	}
	block := make([]byte, msg.Size)
	if _, err := io.ReadFull(stream, block); err != nil {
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
	if frame.Type == protocol.TypeFileStatus {
		if _, ok := want.(*wire.FileStatus); !ok {
			status := new(wire.FileStatus)
			if err := frame.Decode(status); err != nil {
				return err
			}
			if status.GetRank() > 0 && status.GetRecheck() > 0 {
				return &Queued{Rank: status.GetRank(), Recheck: time.Duration(min(max(status.GetRecheck(), 1800), 14400)) * time.Second}
			}
			if status.Have != nil {
				return ErrIncomplete
			}
			return ErrBlockLayout
		}
	}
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
