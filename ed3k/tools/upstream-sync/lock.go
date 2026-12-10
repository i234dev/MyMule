package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

// lockFile mirrors the parts of UPSTREAM.lock that the generator uses.
// Unknown fields are ignored; they document dependencies used elsewhere.
type lockFile struct {
	Go struct {
		Version       string   `json:"version"`
		Module        string   `json:"module"`
		ModuleVersion string   `json:"module_version"`
		H1            string   `json:"h1"`
		Copied        []string `json:"copied"`
	} `json:"go"`
	QuicGo struct {
		Module       string   `json:"module"`
		Version      string   `json:"version"`
		H1           string   `json:"h1"`
		GoModH1      string   `json:"gomod_h1"`
		ExcludedDirs []string `json:"excluded_dirs"`
	} `json:"quic-go"`

	digest string // sha256 of the raw lock file
}

func readLock(path string) (*lockFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var l lockFile
	if err := json.Unmarshal(raw, &l); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if l.Go.Module == "" || l.Go.ModuleVersion == "" || l.Go.H1 == "" || len(l.Go.Copied) == 0 {
		return nil, fmt.Errorf("%s: incomplete \"go\" entry", path)
	}
	if l.QuicGo.Module == "" || l.QuicGo.Version == "" || l.QuicGo.H1 == "" || l.QuicGo.GoModH1 == "" {
		return nil, fmt.Errorf("%s: incomplete \"quic-go\" entry", path)
	}
	sum := sha256.Sum256(raw)
	l.digest = hex.EncodeToString(sum[:])
	return &l, nil
}
