package peer

import (
	"bytes"
	"testing"

	"mymule/internal/ed2k"
	"mymule/internal/proto"
)

var compFile = ed2k.Hash{7, 7, 7}

// FuzzCompressedBlock: whatever packets a peer sends for a block, we keep
// at most maxPacked(size) bytes, and what comes out is exactly the block's
// size, or an error.
func FuzzCompressedBlock(f *testing.F) {
	data := bytes.Repeat([]byte("MyMule compressed block "), 2000)
	packed, _ := CompressBlock(data)
	_, p1 := EncodeCompressedPart(compFile, 0, uint32(len(packed)), packed, false)
	f.Add(uint32(len(data)), p1, []byte{}, false)
	_, p2 := EncodeCompressedPart(compFile, 0, uint32(len(packed)), packed[:len(packed)/2], true)
	_, p3 := EncodeCompressedPart(compFile, 0, uint32(len(packed)), packed[len(packed)/2:], true)
	f.Add(uint32(len(data)), p2, p3, true)
	f.Fuzz(func(t *testing.T, size uint32, a, b []byte, big bool) {
		size = size%BlockSize + 1
		op := byte(OpCompressedPart)
		if big {
			op = OpCompressedPartI64
		}
		blk := NewCompressedBlock(0, int64(size))
		for _, pl := range [][]byte{a, b} {
			d, err := DecodeDataPart(&proto.Packet{Proto: proto.ProtoEMule, Opcode: op, Payload: pl})
			if err != nil {
				continue
			}
			out, err := blk.Add(d)
			if int64(blk.Received()) > maxPacked(int64(size)) {
				t.Fatalf("kept %d bytes for a %d byte block", blk.Received(), size)
			}
			if err == nil && out != nil && len(out) != int(size) {
				t.Fatalf("got %d bytes for a %d byte block", len(out), size)
			}
			if err != nil || out != nil {
				return
			}
		}
	})
}

// FuzzCompressRoundTrip: a block we compress and send in packets reads
// back the same.
func FuzzCompressRoundTrip(f *testing.F) {
	f.Add(bytes.Repeat([]byte{0}, 184320), int64(0), false)
	f.Add([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), int64(1<<33), true)
	f.Fuzz(func(t *testing.T, data []byte, start int64, big bool) {
		if len(data) == 0 || len(data) > BlockSize || start < 0 || (!big && start > 1<<32-1) {
			return
		}
		packed, ok := CompressBlock(data)
		if !ok {
			return
		}
		blk := NewCompressedBlock(start, int64(len(data)))
		var out []byte
		for off := 0; off < len(packed); off += CompressedPacketSize {
			end := min(off+CompressedPacketSize, len(packed))
			op, pl := EncodeCompressedPart(compFile, start, uint32(len(packed)), packed[off:end], big)
			d, err := DecodeDataPart(&proto.Packet{Proto: proto.ProtoEMule, Opcode: op, Payload: pl})
			if err != nil {
				t.Fatal(err)
			}
			out, err = blk.Add(d)
			if err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(out, data) {
			t.Fatalf("round trip: %d bytes back of %d", len(out), len(data))
		}
	})
}
