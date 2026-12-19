package link

import (
	"encoding/base32"
	"strings"
	"testing"

	"lukechampine.com/blake3"
)

func TestFileLink(t *testing.T) {
	root := blake3.Sum256([]byte("x"))
	token := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(root[:]))
	good := "ED3K:file?b3=" + token + "&sz=1&dn=..%2FA+B"
	file, err := ParseFile(good)
	if err != nil || file.Root != root || file.Name != "../A+B" || strings.Contains(file.SafeName(), "/") {
		t.Fatalf("file %v: %v", file, err)
	}
	// Parameter names are literal (§13.2): b%33 is not b3, so the link has none.
	if _, err := ParseFile(strings.Replace(good, "b3=", "b%33=", 1)); err == nil {
		t.Fatal("percent-encoded name read as b3")
	}
	for _, bad := range []string{good + "&sz=2", strings.Replace(good, "sz=1", "sz=01", 1), good + "#ignore", good + "&dn=%ff",
		strings.Replace(good, token, token[:len(token)-1]+string(token[len(token)-1]+1), 1)} {
		if _, err := ParseFile(bad); err == nil {
			t.Fatalf("invalid link accepted %q", bad)
		}
	}
}

func TestNodeLinkAddressPolicy(t *testing.T) {
	const prefix = "ed3k:node?id=cf617f4479e97358c9d31741900a90ae"
	if _, err := ParseNode(prefix+"&ep=127.0.0.1:42", false); err == nil {
		t.Fatal("public loopback accepted")
	}
	if _, err := ParseNode(prefix+"&ep=127.0.0.1:42&ep=[::1]:42", true); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseNode(prefix+"&ep=127.0.0.1:42&ep=127.0.0.2:42", true); err == nil {
		t.Fatal("duplicate family accepted")
	}
}

func fileLink(t *testing.T, content string) string {
	t.Helper()
	root := blake3.Sum256([]byte(content))
	return "ed3k:file?b3=" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(root[:]))
}

// Review F6: empty components and parameters without "=" are ignored.
func TestFileLinkIgnoresEmptyComponents(t *testing.T) {
	base := fileLink(t, "x")
	for _, good := range []string{base + "&sz=1&", base + "&&sz=1", base + "&sz=1&dn", base + "&b3&sz=1&ed2k"} {
		if _, err := ParseFile(good); err != nil {
			t.Fatalf("%q: %v", good, err)
		}
	}
	if _, err := ParseFile(base + "&sz&"); err == nil {
		t.Fatal("link without a usable sz accepted")
	}
	if _, err := ParseFile("ed3k:file?sz=1&b3"); err == nil {
		t.Fatal("link without a usable b3 accepted")
	}
}

// Review F7, F9: wh and hl land in their own fields, and a size of 0 needs
// no particular root.
func TestFileLinkListsAndZeroSize(t *testing.T) {
	file, err := ParseFile(fileLink(t, "not empty") + "&sz=0&ws=w1&wh=t1&hl=h1&hl=h2")
	if err != nil {
		t.Fatal(err)
	}
	if file.Size != 0 || len(file.WebSeeds) != 1 || file.HashTrees[0] != "t1" || len(file.Hosters) != 2 || file.Hosters[0] != "h1" {
		t.Fatalf("parsed %+v", file)
	}
}

// Spec 4e1f73e §13.2: no zone ID and no leading zero in a port or octet.
func TestNodeLinkEndpointForm(t *testing.T) {
	const prefix = "ed3k:node?id=cf617f4479e97358c9d31741900a90ae&ep="
	for _, good := range []string{"10.0.0.1:42", "[fd00::1]:42", "%5Bfd00::1%5D%3A42", "10.0.0.0:1"} {
		if _, err := ParseNode(prefix+good, true); err != nil {
			t.Fatalf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{"10.0.0.1:042", "10.0.0.01:42", "[fe80::1%25eth0]:42", "[fd00::1%25eth0]:42",
		"[10.0.0.1]:42", "fd00::1:42", "10.0.0.1:0", "10.0.0.1:65536", "10.0.0.1:+42", "10.0.0.1:", "[::ffff:10.0.0.1]:42"} {
		if _, err := ParseNode(prefix+bad, true); err == nil {
			t.Fatalf("invalid endpoint %q accepted", bad)
		}
	}
}
