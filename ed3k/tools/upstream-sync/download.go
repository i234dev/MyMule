package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
)

// moduleInfo is the subset of `go mod download -json` output we need.
type moduleInfo struct {
	Path     string
	Version  string
	Dir      string
	Sum      string
	GoModSum string
	Error    string
}

// download fetches module@version into the module cache with the go command
// (which itself checks the go.sum database) and refuses to continue unless
// the reported h1 sums equal the ones pinned in UPSTREAM.lock.
func download(module, version, wantH1, wantGoModH1 string) (*moduleInfo, error) {
	cmd := exec.Command("go", "mod", "download", "-json", module+"@"+version)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var info moduleInfo
	if jerr := json.Unmarshal(out, &info); jerr != nil {
		return nil, fmt.Errorf("go mod download %s@%s: %v\n%s", module, version, err, stderr.Bytes())
	}
	if info.Error != "" {
		return nil, fmt.Errorf("go mod download %s@%s: %s", module, version, info.Error)
	}
	if err != nil {
		return nil, fmt.Errorf("go mod download %s@%s: %v\n%s", module, version, err, stderr.Bytes())
	}
	if info.Sum != wantH1 {
		return nil, fmt.Errorf("%s@%s: module sum %q does not match UPSTREAM.lock h1 %q", module, version, info.Sum, wantH1)
	}
	if wantGoModH1 != "" && info.GoModSum != wantGoModH1 {
		return nil, fmt.Errorf("%s@%s: go.mod sum %q does not match UPSTREAM.lock gomod_h1 %q", module, version, info.GoModSum, wantGoModH1)
	}
	if info.Dir == "" {
		return nil, fmt.Errorf("go mod download %s@%s: no Dir reported", module, version)
	}
	return &info, nil
}
