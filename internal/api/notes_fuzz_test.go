package api

import (
	"net/netip"
	"testing"

	"mymule/internal/kad"
)

// FuzzSummarize: votes, fakes and the average agree with the notes, and
// a file is only suspect when the "fake" notes came from nodes of at
// least three networks (/24), whatever users and nodes the notes name.
func FuzzSummarize(f *testing.F) {
	f.Add([]byte{1, 0, 1, 1, 1, 2, 1, 1, 3, 5, 2, 4}, "fake")
	f.Add([]byte{1, 0, 1, 1, 0, 2}, "")
	f.Fuzz(func(t *testing.T, b []byte, comment string) {
		if len(b) > 600 {
			return
		}
		var list []kad.Note
		fakeNets := map[[3]byte]bool{}
		for i := 0; i+2 < len(b); i += 3 {
			n := kad.Note{Rating: int(b[i] % 6), Comment: comment}
			n.UserHash[0] = b[i+1] % 8                                   // few users
			n.Node = netip.AddrFrom4([4]byte{11, b[i+2] % 5, 0, b[i+2]}) // few networks
			if n.Rating == 1 {
				fakeNets[[3]byte{11, b[i+2] % 5, 0}] = true
			}
			list = append(list, n)
		}
		n := summarize(list)
		if len(n.Comments) > maxComments || n.Fake > n.Votes {
			t.Fatalf("%+v", n)
		}
		if n.Votes > 0 && (n.Average < 1 || n.Average > 5) {
			t.Fatalf("average %v", n.Average)
		}
		if n.Suspect && len(fakeNets) < minFakeNets {
			t.Fatalf("suspect with fake notes from %d networks", len(fakeNets))
		}
	})
}
