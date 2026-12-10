package main

import (
	"fmt"
	"path"
	"strings"
	"testing"
)

// fakeNames returns the last path element, except for quic-go's root package.
func fakeNames(p string) (string, error) {
	if p == quicUpstream {
		return "quic", nil
	}
	if p == "does/not/exist" {
		return "", fmt.Errorf("no such package")
	}
	return path.Base(p), nil
}

func TestRewriteImports(t *testing.T) {
	src := `// Header comment mentioning "internal/cpu".
package tls

import (
	"crypto/aes"
	fipsaes "crypto/internal/fips140/aes"
	"crypto/internal/fips140/aes/gcm"
	_ "crypto/internal/boring"
	"internal/cpu" // trailing comment
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/internal/protocol"
	"crypto/tls"
)

import "internal/godebug"

var s = "internal/byteorder" // a string literal, not an import: untouched

// see crypto/internal/fips140/tls13
var _ = aes.BlockSize
`
	got, err := rewriteImports("x.go", []byte(src), fakeNames)
	if err != nil {
		t.Fatal(err)
	}
	out := string(got)
	for _, want := range []string{
		`// Header comment mentioning "internal/cpu".`,
		"\t\"crypto/aes\"\n",
		"\tfipsaes \"mymule/ed3k/third_party/shim/fipsaes\"\n",
		"\tgcm \"mymule/ed3k/third_party/shim/fipsgcm\"\n",
		"\t_ \"mymule/ed3k/third_party/shim/boring\"\n",
		"\tcpu \"mymule/ed3k/third_party/shim/cpu\" // trailing comment\n",
		"\tquic \"mymule/ed3k/third_party/gen/quic\"\n",
		"\tprotocol \"mymule/ed3k/third_party/gen/quic/internal/protocol\"\n",
		"\ttls \"mymule/ed3k/third_party/gen/tls\"\n",
		"import godebug \"mymule/ed3k/third_party/shim/godebug\"\n",
		`var s = "internal/byteorder" // a string literal, not an import: untouched`,
		"// see crypto/internal/fips140/tls13\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n--- output:\n%s", want, out)
		}
	}
	// Idempotent: a second pass changes nothing.
	again, err := rewriteImports("x.go", got, fakeNames)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != out {
		t.Errorf("second rewrite changed the file:\n%s", again)
	}
}

func TestRewriteImportsRejectsUnmappedPrivate(t *testing.T) {
	for _, imp := range []string{"internal/race", "crypto/internal/fips140/sha3", "vendor/golang.org/x/net/dns/dnsmessage"} {
		src := "package p\n\nimport _ \"" + imp + "\"\n"
		if _, err := rewriteImports("x.go", []byte(src), fakeNames); err == nil {
			t.Errorf("import %q: want error, got none", imp)
		}
	}
	// External modules with "internal" in their path are fine.
	src := "package p\n\nimport _ \"golang.org/x/crypto/internal/poly1305\"\n"
	if _, err := rewriteImports("x.go", []byte(src), fakeNames); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestRewriteImportsNameLookupError(t *testing.T) {
	saved := stdImportMap["does/not/exist"]
	stdImportMap["does/not/exist"] = "x/y"
	defer func() {
		if saved == "" {
			delete(stdImportMap, "does/not/exist")
		}
	}()
	src := "package p\n\nimport \"does/not/exist\"\n"
	if _, err := rewriteImports("x.go", []byte(src), fakeNames); err == nil {
		t.Error("want error when the original package name cannot be resolved")
	}
}
