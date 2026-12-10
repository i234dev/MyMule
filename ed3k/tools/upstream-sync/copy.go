package main

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// goCopyDest maps every "copied" entry of UPSTREAM.lock (relative to the Go
// toolchain module root) to its destination under gen/.
var goCopyDest = map[string]string{
	"src/crypto/tls": "tls",
	"src/crypto/internal/fips140/tls13/tls13.go":             "tlsdeps/tls13/tls13.go",
	"src/crypto/internal/fips140/tls12/tls12.go":             "tlsdeps/tls12/tls12.go",
	"src/internal/byteorder/byteorder.go":                    "tlsdeps/byteorder/byteorder.go",
	"src/crypto/internal/fips140deps/byteorder/byteorder.go": "tlsdeps/fipsbyteorder/byteorder.go",
}

// tlsDropped lists files of src/crypto/tls that are deliberately not copied.
// Every entry must also be recorded, with the same reason, in
// third_party/EXCLUSIONS.md.
var tlsDropped = map[string]string{
	"bogo_shim_test.go":         "BoGo: needs the BoringSSL test runner, git and network",
	"bogo_shim_unix_test.go":    "BoGo: needs the BoringSSL test runner, git and network",
	"bogo_shim_notunix_test.go": "BoGo: needs the BoringSSL test runner, git and network",
	"link_test.go":              "builds programs importing GOROOT crypto/tls and inspects them with go tool nm; it tests the standard library, not this copy",
	"example_test.go":           "compile-only examples (no Output, never run) that pass a Config to net/http, which accepts only crypto/tls.Config",
}

// goLicenseFiles are copied from the toolchain root next to every Go-derived tree.
var goLicenseFiles = []string{"LICENSE", "PATENTS"}

func copyGo(lock *lockFile, goRoot, root string) error {
	for _, entry := range lock.Go.Copied {
		dest, ok := goCopyDest[entry]
		if !ok {
			return fmt.Errorf("UPSTREAM.lock copies %q but the generator has no destination for it", entry)
		}
		src := filepath.Join(goRoot, filepath.FromSlash(entry))
		if entry == "src/crypto/tls" {
			if err := copyTLS(src, filepath.Join(root, dest)); err != nil {
				return err
			}
			continue
		}
		if err := copyFile(src, filepath.Join(root, filepath.FromSlash(dest))); err != nil {
			return err
		}
	}
	for _, dir := range []string{"tls", "tlsdeps"} {
		for _, name := range goLicenseFiles {
			if err := copyFile(filepath.Join(goRoot, name), filepath.Join(root, dir, name)); err != nil {
				return err
			}
		}
	}
	return nil
}

// copyTLS copies crypto/tls: every *.go file of the package directory (tests
// included) and testdata/; not fipsonly/ nor internal/fips140tls/ (shimmed),
// nor bogo_config.json (BoGo is excluded) nor the files in tlsDropped.
func copyTLS(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		switch {
		case e.IsDir() && name == "testdata":
			if err := copyDir(filepath.Join(src, name), filepath.Join(dst, name), nil); err != nil {
				return err
			}
		case e.IsDir():
			// fipsonly/ and internal/: not copied.
		case strings.HasSuffix(name, ".go"):
			if _, drop := tlsDropped[name]; drop {
				seen[name] = true
				continue
			}
			if err := copyFile(filepath.Join(src, name), filepath.Join(dst, name)); err != nil {
				return err
			}
		}
	}
	for name := range tlsDropped {
		if !seen[name] {
			return fmt.Errorf("tlsDropped lists %s, which upstream no longer has", name)
		}
	}
	return nil
}

// copyQuic copies quic-go minus excluded_dirs, hidden directories, *.md,
// and non-Go tooling files: it keeps *.go, the root LICENSE, and data files
// under testdata/ directories (except scripts).
func copyQuic(lock *lockFile, src, root string) error {
	dst := filepath.Join(root, "quic")
	keep := func(rel string, d fs.DirEntry) (bool, error) {
		parts := strings.Split(rel, "/")
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") {
				return false, nil
			}
			if len(parts) == 1 && slices.Contains(lock.QuicGo.ExcludedDirs, parts[0]) {
				return false, nil
			}
			return true, nil
		}
		name := d.Name()
		switch {
		case strings.HasSuffix(name, ".go"):
			return true, nil
		case rel == "LICENSE":
			return true, nil
		case slices.Contains(parts[:len(parts)-1], "testdata"):
			ext := path.Ext(name)
			return ext != ".md" && ext != ".sh", nil
		}
		return false, nil
	}
	for _, ex := range lock.QuicGo.ExcludedDirs {
		if _, err := os.Stat(filepath.Join(src, ex)); err != nil {
			return fmt.Errorf("quic-go excluded_dirs lists %q: %v", ex, err)
		}
	}
	return copyDir(src, dst, keep)
}

// copyDir copies src to dst recursively; keep (if non-nil) filters entries by
// slash-separated path relative to src.
func copyDir(src, dst string, keep func(rel string, d fs.DirEntry) (bool, error)) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if keep != nil {
			ok, err := keep(rel, d)
			if err != nil {
				return err
			}
			if !ok {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s: not a regular file", p)
		}
		return copyFile(p, filepath.Join(dst, filepath.FromSlash(rel)))
	})
}

// copyFile copies one file with fixed permissions (module cache files are
// read-only; the generated tree must not depend on source modes).
func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o644)
}
