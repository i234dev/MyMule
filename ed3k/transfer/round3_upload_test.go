package transfer

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

type slowReader struct{ r io.ReaderAt }

func (s slowReader) ReadAt(p []byte, off int64) (int, error) {
	time.Sleep(400 * time.Millisecond)
	return s.r.ReadAt(p, off)
}

// X30: a range is outstanding until its Block is sent (§12.2), so a slot
// whose last block takes longer than the 30 s to read and send keeps the
// slot while the downloader asks the next block at once.
func TestSlowBlockKeepsSlot(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	data := bytes.Repeat([]byte{7}, 3*filehash.BlockSize)
	f0 := sharedOf(t, data)
	f := &SharedFile{reader: slowReader{bytes.NewReader(data)}, tree: f0.tree, name: "x"}
	u := NewUploader(1, false)
	u.slotIdle = 200 * time.Millisecond
	u.Share(f)
	s, _ := grantedStream(t, ctx, u, f)
	for i := uint64(0); i < 3; i++ {
		protocol.WriteFrame(s, &wire.BlockRequest{Offset: []uint64{i * filehash.BlockSize}, Length: []uint32{filehash.BlockSize}}, false)
		frame, err := protocol.ReadFrame(s)
		if err != nil {
			t.Fatal(err)
		}
		if frame.Type != protocol.TypeBlock {
			st := new(wire.FileStatus)
			frame.Decode(st)
			t.Fatalf("block %d: got type %v (rank %d recheck %d) instead of a Block", i, frame.Type, st.GetRank(), st.GetRecheck())
		}
		buf := make([]byte, filehash.BlockSize)
		if _, err := io.ReadFull(s, buf); err != nil {
			t.Fatal(err)
		}
	}
}
