package main

import (
	"fmt"
	"go/format"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"strings"
)

const (
	modPath = "mymule/ed3k"
	genPath = modPath + "/third_party/gen"
	shimPkg = modPath + "/third_party/shim"
)

// stdImportMap maps GOROOT-private (or forked) import paths to their
// replacement. Exact matches only. CONTRACT.md "The generator" step 3 is the
// authoritative list; extend it only with a reason in third_party/README.md.
var stdImportMap = map[string]string{
	"crypto/internal/boring":                shimPkg + "/boring",
	"crypto/internal/fips140/aes":           shimPkg + "/fipsaes",
	"crypto/internal/fips140/aes/gcm":       shimPkg + "/fipsgcm",
	"crypto/internal/fips140/tls12":         genPath + "/tlsdeps/tls12",
	"crypto/internal/fips140/tls13":         genPath + "/tlsdeps/tls13",
	"crypto/internal/fips140/hkdf":          shimPkg + "/hkdf",
	"crypto/internal/fips140/hmac":          shimPkg + "/hmac",
	"crypto/internal/fips140/sha256":        shimPkg + "/sha256",
	"crypto/internal/fips140/sha512":        shimPkg + "/sha512",
	"crypto/internal/fips140":               shimPkg + "/fips140",
	"crypto/internal/fips140deps/byteorder": genPath + "/tlsdeps/fipsbyteorder",
	"crypto/tls/internal/fips140tls":        shimPkg + "/fips140tls",
	"internal/byteorder":                    genPath + "/tlsdeps/byteorder",
	"internal/cpu":                          shimPkg + "/cpu",
	"internal/godebug":                      shimPkg + "/godebug",
	// test-only
	"internal/testenv":           shimPkg + "/testenv",
	"crypto/internal/cryptotest": shimPkg + "/cryptotest",
	"crypto/internal/rand":       shimPkg + "/rand",
	// the forked package itself (external test files, quic-go)
	"crypto/tls": genPath + "/tls",
}

const quicUpstream = "github.com/quic-go/quic-go"

// mapImport returns the rewritten import path for path, if any.
func mapImport(path string) (string, bool) {
	if p, ok := stdImportMap[path]; ok {
		return p, true
	}
	if path == quicUpstream {
		return genPath + "/quic", true
	}
	if rest, ok := strings.CutPrefix(path, quicUpstream+"/"); ok {
		return genPath + "/quic/" + rest, true
	}
	return "", false
}

// isPrivateImport reports whether path can only be imported from GOROOT (or
// from upstream quic-go), so it must never survive the rewrite.
func isPrivateImport(path string) bool {
	if strings.HasPrefix(path, modPath+"/") {
		return false
	}
	return path == "internal" || strings.HasPrefix(path, "internal/") ||
		strings.Contains(path, "/internal/") && !strings.Contains(path, ".") ||
		strings.HasPrefix(path, "vendor/") ||
		path == quicUpstream || strings.HasPrefix(path, quicUpstream+"/")
}

// rewriteImports rewrites the import specs of one Go source file. Only the
// import path literals are touched (plus an inserted explicit name), never any
// other text. pkgName returns the package name declared by the ORIGINAL
// import path, which becomes the explicit import name so that the file keeps
// compiling unchanged. The result is gofmt-formatted.
func rewriteImports(filename string, src []byte, pkgName func(origPath string) (string, error)) ([]byte, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.ImportsOnly|parser.ParseComments)
	if err != nil {
		return nil, err
	}
	type edit struct {
		off, end int
		text     string
	}
	var edits []edit
	for _, spec := range f.Imports {
		orig, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, fmt.Errorf("%s: bad import %s", filename, spec.Path.Value)
		}
		newPath, ok := mapImport(orig)
		if !ok {
			if isPrivateImport(orig) {
				return nil, fmt.Errorf("%s: import %q has no mapping (see CONTRACT.md, generator step 3)", filename, orig)
			}
			continue
		}
		text := strconv.Quote(newPath)
		if spec.Name == nil {
			name, err := pkgName(orig)
			if err != nil {
				return nil, fmt.Errorf("%s: %v", filename, err)
			}
			text = name + " " + text
		}
		edits = append(edits, edit{
			off:  fset.Position(spec.Path.Pos()).Offset,
			end:  fset.Position(spec.Path.End()).Offset,
			text: text,
		})
	}
	out := src
	if len(edits) > 0 {
		sort.Slice(edits, func(i, j int) bool { return edits[i].off > edits[j].off })
		out = append([]byte(nil), src...)
		for _, e := range edits {
			out = append(out[:e.off:e.off], append([]byte(e.text), out[e.end:]...)...)
		}
	}
	formatted, err := format.Source(out)
	if err != nil {
		return nil, fmt.Errorf("%s: gofmt after rewrite: %v", filename, err)
	}
	return formatted, nil
}
