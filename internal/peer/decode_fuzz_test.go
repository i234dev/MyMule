package peer

import (
	"testing"

	"mymule/internal/proto"
)

// FuzzDecodePeer: whatever a peer sends, the decoders return an error or
// something within the limits, never panic. (One fuzz input goes through
// all of them: they read the same kind of bytes.)
func FuzzDecodePeer(f *testing.F) {
	f.Add([]byte{16, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0, 0, 0, 0, 0x36, 0x12, 0, 0, 0, 0}, byte(1))
	f.Add(make([]byte, 40), byte(4))
	f.Fuzz(func(t *testing.T, b []byte, v byte) {
		if len(b) > 1<<16 {
			return
		}
		DecodeHello(b, v&1 == 1)
		if _, parts, err := DecodeFileStatus(b); err == nil && len(parts) > len(b)*8 {
			t.Fatalf("%d parts from %d bytes", len(parts), len(b))
		}
		if _, hashes, err := DecodeHashSet(b); err == nil && len(hashes)*16 > len(b) {
			t.Fatalf("%d hashes from %d bytes", len(hashes), len(b))
		}
		DecodeAICHFileHash(b)
		DecodeAICHRequest(b)
		DecodeAICHAnswer(b)
		DecodeReaskFilePing(b, v)
		DecodeReaskAck(b, v)
		if _, srcs, err := DecodeAnswerSources(b, v); err == nil && len(srcs) > len(b) {
			t.Fatalf("%d sources from %d bytes", len(srcs), len(b))
		}
		DecodeRequestSources(&proto.Packet{Proto: proto.ProtoEMule, Payload: b}, v)
		DecodeDataPart(&proto.Packet{Proto: proto.ProtoEMule, Opcode: OpCompressedPart, Payload: b})
		DecodeDataPart(&proto.Packet{Proto: proto.ProtoEMule, Opcode: OpCompressedPartI64, Payload: b})
	})
}
