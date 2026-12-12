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
	stream, err := session.OpenFile(ctx, &wire.FileRequest{Root: root[:]})
	if err != nil {
		return err
	}
	defer stream.CancelRead(0)
	closed := false
	defer func() {
		if !closed {
			stream.CancelWrite(0)
		}
	}()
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
	} else if err := downloadBlocks(stream, root, size, status.Have, dst); err != nil {
		var bad *badBlock
		if errors.As(err, &bad) {
			if writeErr := protocol.WriteFrame(stream, &wire.BadBlock{Offset: bad.offset}, false); writeErr == nil {
				closed = stream.Close() == nil
			}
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

func downloadBlocks(stream *transport.Stream, root filehash.Digest, size uint64, bitmap []byte, dst io.Writer) error {
	total := 1 + (size-1)/filehash.BlockSize
	var verified *filehash.VerifiedRange
	for pos := uint64(0); pos < total; pos++ {
		if total > 1 && pos%filehash.MaxHashCount == 0 {
			count := uint32(min(total-pos, filehash.MaxHashCount))
			if err := protocol.WriteFrame(stream, &wire.HashRequest{First: pos, Count: count}, false); err != nil {
				return err
			}
			proof := new(wire.HashAnswer)
			if err := readMessage(stream, proof); err != nil {
				return err
			}
			var err error
			verified, err = filehash.VerifyProof(root, size, pos, count, proof)
			if err != nil {
				return err
			}
		}
		offset := pos * filehash.BlockSize
		piece := offset / filehash.PieceSize
		if piece/8 < uint64(len(bitmap)) && bitmap[piece/8]&(1<<(piece%8)) == 0 {
			return ErrBlockLayout
		}
		length := uint32(min(size-offset, filehash.BlockSize))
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
		var verifyErr error
		if verified == nil {
			verifyErr = filehash.VerifySmall(root, size, block)
		} else {
			verifyErr = verified.VerifyBlock(pos, block)
		}
		if verifyErr != nil {
			return &badBlock{offset, verifyErr}
		}
		if err := writeBlock(dst, block); err != nil {
			return err
		}
	}
	return nil
}

func readMessage(stream io.Reader, want proto.Message) error {
	frame, err := protocol.ReadFrame(stream)
	if err != nil {
		return err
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
