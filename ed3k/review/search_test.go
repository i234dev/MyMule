package review

import (
	"bytes"
	"testing"
)

// Review F13: search hits carry b3 in lower case (§13.2).
func TestFileLinkLowerCase(t *testing.T) {
	got := fileLink(bytes.Repeat([]byte{0xff}, 32), 7, bytes.Repeat([]byte{0xab}, 16))
	want := "ed3k:file?b3=777777777777777777777777777777777777777777777777777q&sz=7&ed2k=abababababababababababababababab"
	if got != want {
		t.Fatalf("%s\nwant %s", got, want)
	}
}
