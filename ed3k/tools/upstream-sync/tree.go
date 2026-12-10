package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// pkgNames resolves the package name declared by an ORIGINAL import path,
// reading the upstream sources (GOROOT src or the quic-go module).
type pkgNames struct {
	goSrc, quicDir string
	cache          map[string]string
}

func newPkgNames(goSrc, quicDir string) *pkgNames {
	return &pkgNames{goSrc: goSrc, quicDir: quicDir, cache: map[string]string{}}
}

func (p *pkgNames) lookup(importPath string) (string, error) {
	if n, ok := p.cache[importPath]; ok {
		return n, nil
	}
	dir := filepath.Join(p.goSrc, filepath.FromSlash(importPath))
	if importPath == quicUpstream {
		dir = p.quicDir
	} else if rest, ok := strings.CutPrefix(importPath, quicUpstream+"/"); ok {
		dir = filepath.Join(p.quicDir, filepath.FromSlash(rest))
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("package name of %q: %v", importPath, err)
	}
	name := ""
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, e.Name()), nil, parser.PackageClauseOnly)
		if err != nil {
			return "", err
		}
		n := f.Name.Name
		if n == "main" || n == "documentation" {
			continue
		}
		if name != "" && name != n {
			return "", fmt.Errorf("package name of %q: both %q and %q", importPath, name, n)
		}
		name = n
	}
	if name == "" {
		return "", fmt.Errorf("package name of %q: no Go files in %s", importPath, dir)
	}
	p.cache[importPath] = name
	return name, nil
}

func walkGo(root string, fn func(path string) error) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".go") {
			return fn(p)
		}
		return nil
	})
}

func rewriteTree(root string, pkgName func(string) (string, error)) error {
	return walkGo(root, func(p string) error {
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out, err := rewriteImports(p, src, pkgName)
		if err != nil {
			return err
		}
		return os.WriteFile(p, out, 0o644)
	})
}

func formatTree(root string) error {
	return walkGo(root, func(p string) error {
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out, err := format.Source(src)
		if err != nil {
			return fmt.Errorf("gofmt %s: %v", p, err)
		}
		if bytes.Equal(src, out) {
			return nil
		}
		return os.WriteFile(p, out, 0o644)
	})
}

// patchDirs are applied in this order, each in file name order.
var patchDirs = []string{"third_party/patches/tls", "third_party/patches/quic"}

// applyPatches applies the patch series with GNU patch and returns a digest of
// the series. Any failure, fuzz, or already-applied hunk is an error.
func applyPatches(root string) (string, error) {
	h := sha256.New()
	for _, dir := range patchDirs {
		matches, err := filepath.Glob(filepath.Join(dir, "*.patch"))
		if err != nil {
			return "", err
		}
		sort.Strings(matches)
		for _, m := range matches {
			abs, err := filepath.Abs(m)
			if err != nil {
				return "", err
			}
			data, err := os.ReadFile(abs)
			if err != nil {
				return "", err
			}
			fmt.Fprintf(h, "%s\x00%d\x00", filepath.ToSlash(m), len(data))
			h.Write(data)

			cmd := exec.Command("patch", "-p1", "--forward", "--no-backup-if-mismatch",
				"--fuzz=0", "--batch", "--reject-file=-", "-d", root, "-i", abs)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return "", fmt.Errorf("patch %s failed: %v\n%s", m, err, out)
			}
			if bytes.Contains(out, []byte("fuzz")) || bytes.Contains(out, []byte("FAILED")) ||
				bytes.Contains(out, []byte("Reversed")) || bytes.Contains(out, []byte("Skipping")) {
				return "", fmt.Errorf("patch %s did not apply cleanly:\n%s", m, out)
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// compareTrees compares two directory trees byte for byte and returns one
// line per difference.
func compareTrees(want, got string) ([]string, error) {
	a, err := readTree(want)
	if err != nil {
		return nil, err
	}
	b, err := readTree(got)
	if err != nil {
		return nil, err
	}
	var diffs []string
	for p, da := range a {
		db, ok := b[p]
		switch {
		case !ok:
			diffs = append(diffs, "missing:  "+p)
		case !bytes.Equal(da, db):
			diffs = append(diffs, "differs:  "+p)
		}
	}
	for p := range b {
		if _, ok := a[p]; !ok {
			diffs = append(diffs, "extra:    "+p)
		}
	}
	sort.Strings(diffs)
	return diffs, nil
}

func readTree(root string) (map[string][]byte, error) {
	files := map[string][]byte{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = data
		return nil
	})
	return files, err
}
