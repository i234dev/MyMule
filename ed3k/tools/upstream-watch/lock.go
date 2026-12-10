package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Lock holds the parts of UPSTREAM.lock this tool needs.
type Lock struct {
	Go struct {
		Version string   `json:"version"` // go1.27.5
		Commit  string   `json:"commit"`
		Copied  []string `json:"copied"`
	} `json:"go"`
	QuicGo struct {
		Module  string `json:"module"`
		Version string `json:"version"`
	} `json:"quic-go"`
	Dependencies map[string]struct {
		Version string `json:"version"`
	} `json:"dependencies"`
}

func readLock(path string) (*Lock, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var l Lock
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if !strings.HasPrefix(l.Go.Version, "go") || l.Go.Commit == "" || len(l.Go.Copied) == 0 {
		return nil, fmt.Errorf("%s: go.version, go.commit or go.copied missing", path)
	}
	if l.QuicGo.Version == "" {
		return nil, fmt.Errorf("%s: quic-go.version missing", path)
	}
	return &l, nil
}

// goModVersions returns the versions of the given modules required by a
// go.mod (both "require x v" lines and lines inside a require block).
// Modules that are not required are absent from the result.
func goModVersions(gomod string, modules []string) map[string]string {
	want := map[string]bool{}
	for _, m := range modules {
		want[m] = true
	}
	out := map[string]string{}
	for _, line := range strings.Split(gomod, "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) > 0 && f[0] == "require" {
			f = f[1:]
		}
		if len(f) == 2 && want[f[0]] && strings.HasPrefix(f[1], "v") {
			out[f[0]] = f[1]
		}
	}
	return out
}

// copiedPath reports whether a repository path (relative to the Go
// repository root) lies inside one of the copied paths of the lock. An
// entry that ends in ".go" is a single file; any other entry is a directory.
func copiedPath(copied []string, file string) (string, bool) {
	for _, c := range copied {
		if strings.HasSuffix(c, ".go") {
			if file == c {
				return c, true
			}
		} else if file == c || strings.HasPrefix(file, c+"/") {
			return c, true
		}
	}
	return "", false
}
