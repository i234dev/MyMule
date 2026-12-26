package main

import (
	"os"
	"path/filepath"
	"testing"

	"mymule/internal/config"
	"mymule/internal/ed2k"
	"mymule/internal/ed3knet"
)

// A new installation takes the hash of its ed3k node; an existing one keeps
// its own, and its credits, unless told to change.
func TestUserHashWithED3K(t *testing.T) {
	old := settings
	t.Cleanup(func() { settings = old })
	settings = config.Defaults()

	dir := t.TempDir()
	t.Setenv("MYMULE_HOME", dir)
	h, err := userHash()
	if err != nil || !ed3knet.IsDerived(h) {
		t.Fatal(h, err)
	}
	if again, _ := userHash(); again != h {
		t.Fatal("not kept")
	}
	// The key is lost: the hash of a node that is no more is replaced.
	os.Remove(filepath.Join(dir, ed3kKeyFile))
	if again, err := userHash(); err != nil || again == h || !ed3knet.IsDerived(again) {
		t.Fatal(again, err)
	}

	dir = t.TempDir()
	t.Setenv("MYMULE_HOME", dir)
	mine := ed2k.Hash{1, 2, 3, 4, 5, 14, 7, 8, 9, 10, 11, 12, 13, 14, 111, 16}
	os.WriteFile(filepath.Join(dir, "userhash.dat"), mine[:], 0o600)
	if got, err := userHash(); err != nil || got != mine {
		t.Fatal("an existing hash changed:", got, err)
	}
	settings.ED3KUserHash = true
	if got, err := userHash(); err != nil || !ed3knet.IsDerived(got) {
		t.Fatal(got, err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "userhash.old")); err != nil || string(b) != string(mine[:]) {
		t.Fatal("the old hash is not kept:", err)
	}
}

// Trouble with the ed3k key costs ed3k, never eD2K: a new installation then
// starts with an ordinary user hash. A key file cut short is made again.
func TestUserHashWithoutKey(t *testing.T) {
	old := settings
	t.Cleanup(func() { settings = old })
	settings = config.Defaults()
	dir := t.TempDir()
	t.Setenv("MYMULE_HOME", dir)
	os.Mkdir(filepath.Join(dir, ed3kKeyFile), 0o755) // cannot be a key
	h, err := userHash()
	if err != nil || h == (ed2k.Hash{}) || ed3knet.IsDerived(h) {
		t.Fatal(h, err)
	}
	dir = t.TempDir()
	t.Setenv("MYMULE_HOME", dir)
	os.WriteFile(filepath.Join(dir, ed3kKeyFile), nil, 0o600)
	if h, err := userHash(); err != nil || !ed3knet.IsDerived(h) {
		t.Fatal(h, err)
	}
	// Readable by others (a copy, a restore): made private, not refused.
	os.Chmod(filepath.Join(dir, ed3kKeyFile), 0o644)
	if _, err := ed3knet.LoadKey(filepath.Join(dir, ed3kKeyFile)); err != nil {
		t.Fatal(err)
	}
}
