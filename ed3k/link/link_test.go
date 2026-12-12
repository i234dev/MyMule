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
