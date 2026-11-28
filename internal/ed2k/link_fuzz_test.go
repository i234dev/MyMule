package ed2k

import "testing"

// FuzzParseLink: an ed2k link that reads has a valid size and writes out
// and reads back the same. (An empty name is fine: the download is saved
// as "download".)
func FuzzParseLink(f *testing.F) {
	f.Add("ed2k://|file|My.File.mkv|734003200|0123456789ABCDEF0123456789ABCDEF|/")
	f.Add("ed2k://|file|a%20b.iso|5|0123456789ABCDEF0123456789ABCDEF|h=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|/")
	f.Add("ed2k://|file|x|1|0123456789ABCDEF0123456789ABCDEF|sources,1.2.3.4:4662|/")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			return
		}
		l, err := ParseLink(s)
		if err != nil {
			return
		}
		if !ValidSize(l.Size) {
			t.Fatalf("%q: size %d", s, l.Size)
		}
		again, err := ParseLink(l.String())
		if err != nil || again.Hash != l.Hash || again.Size != l.Size || again.Name != l.Name {
			t.Fatalf("%q -> %q does not read back: %v", s, l.String(), err)
		}
	})
}
