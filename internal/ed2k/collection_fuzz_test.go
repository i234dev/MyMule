package ed2k

import (
	"testing"

	"mymule/internal/proto"
)

func collSeed(files int, name string) []byte {
	var w proto.Writer
	w.U32(2)
	w.U32(1)
	w.WriteTag(proto.Tag{ID: collName, Type: proto.TagString, Str: name})
	w.U32(uint32(files))
	for i := range files {
		w.U32(3)
		w.WriteTag(proto.Tag{ID: collName, Type: proto.TagString, Str: "file.iso"})
		w.WriteTag(proto.Tag{ID: collSize, Type: proto.TagUint32, Int: uint64(1000 + i)})
		h := make([]byte, 16)
		h[0] = byte(i + 1)
		w.WriteTag(proto.Tag{ID: collHash, Type: proto.TagHash16, Bytes: h})
	}
	return w.B
}

// FuzzParseCollection: no panic; at most MaxCollectionFiles files, each a
// link that reads back the same.
func FuzzParseCollection(f *testing.F) {
	f.Add(collSeed(2, "My collection"))
	f.Add(collSeed(0, ""))
	f.Add([]byte("ed2k://|file|a.iso|1000|0123456789ABCDEF0123456789ABCDEF|/\nfoo ed2k://|file|b.iso|5|0123456789ABCDEF0123456789ABCDEE|/"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<16 {
			return
		}
		_, links, err := ParseCollection(b)
		if err != nil {
			return
		}
		if len(links) > MaxCollectionFiles {
			t.Fatalf("%d links", len(links))
		}
		for _, l := range links {
			again, err := ParseLink(l.String())
			if err != nil || again.Hash != l.Hash || again.Size != l.Size || again.Name != l.Name {
				t.Fatalf("link %q does not read back: %v", l.String(), err)
			}
			if l.Size <= 0 {
				t.Fatalf("size %d", l.Size)
			}
		}
	})
}
