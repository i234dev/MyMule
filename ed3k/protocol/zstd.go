package protocol

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/klauspost/compress/zstd"
)

const zstdMagic = "\x28\xb5\x2f\xfd"

var encoders, decoders sync.Pool

func compressBody(body []byte) ([]byte, error) {
	enc, _ := encoders.Get().(*zstd.Encoder)
	if enc == nil {
		var err error
		enc, err = zstd.NewWriter(nil, zstd.WithEncoderCRC(false),
			zstd.WithWindowSize(MaxBodySize), zstd.WithEncoderConcurrency(1))
		if err != nil {
			return nil, err
		}
	}
	defer encoders.Put(enc)
	var out bytes.Buffer
	enc.Reset(&out)
	defer enc.Reset(nil)
	if _, err := enc.Write(body); err != nil {
		return nil, err
	}
	// Flush selects the streaming encoding with no frame content size.
	if err := enc.Flush(); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return out.Bytes()[len(zstdMagic):], nil
}

func decompressBody(body []byte) ([]byte, error) {
	return decompressBounded(body, MaxBodySize)
}

// DecodeBlock decodes a single magicless compressed file block of the given
// plain length. File blocks never carry a dictionary.
func DecodeBlock(body []byte, plain int) ([]byte, error) {
	const maxBlock = 256 << 10
	if plain < 1 || plain > maxBlock || len(body) > maxBlock {
		return nil, ErrMalformed
	}
	raw, err := decompressBounded(body, plain)
	if err != nil || len(raw) != plain {
		return nil, ErrMalformed
	}
	return raw, nil
}

func decompressBounded(body []byte, limit int) ([]byte, error) {
	if len(body) > MaxBodySize {
		return nil, ErrMalformed
	}
	encoded := append([]byte(zstdMagic), body...)
	var h zstd.Header
	if err := h.Decode(encoded); err != nil || h.WindowSize > MaxBodySize || h.FrameContentSize > uint64(limit) {
		return nil, ErrMalformed
	}
	if !oneZstdFrame(encoded[h.HeaderSize:], h.HasCheckSum) {
		return nil, ErrMalformed
	}
	if h.DictionaryID != 0 {
		return nil, ErrUnsupported
	}
	dec, _ := decoders.Get().(*zstd.Decoder)
	if dec == nil {
		var err error
		dec, err = zstd.NewReader(nil, zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxWindow(MaxBodySize), zstd.WithDecoderMaxMemory(MaxBodySize),
			zstd.WithDecodeBuffersBelow(0))
		if err != nil {
			return nil, err
		}
	}
	defer decoders.Put(dec)
	defer func() { _ = dec.Reset(nil) }()
	if err := dec.Reset(bytes.NewReader(encoded)); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	out, err := io.ReadAll(io.LimitReader(dec, int64(limit)+1))
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if len(out) > limit || h.HasFCS && uint64(len(out)) != h.FrameContentSize {
		return nil, ErrMalformed
	}
	return out, nil
}

// The streaming zstd decoder accepts concatenated frames. Check the block
// boundaries first so a body contains exactly one frame.
func oneZstdFrame(blocks []byte, checksum bool) bool {
	for len(blocks) >= 3 {
		header := int(blocks[0]) | int(blocks[1])<<8 | int(blocks[2])<<16
		size := header >> 3
		if size > 128<<10 {
			return false
		}
		switch (header >> 1) & 3 {
		case 1: // Run-length block: one serialized byte.
			size = 1
		case 3: // Reserved.
			return false
		}
		if len(blocks)-3 < size {
			return false
		}
		blocks = blocks[3+size:]
		if header&1 != 0 {
			return checksum && len(blocks) == 4 || !checksum && len(blocks) == 0
		}
	}
	return false
}
