package identity

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
)

// TestSaveNeverShowsPartialFile: while Save runs, a concurrent reader of the
// path sees either no file or the complete key file, never an empty or
// partial one (what a crash at that moment would leave behind).
func TestSaveNeverShowsPartialFile(t *testing.T) {
	k, err := NodeKeyFromSeed(unhex(t, vecSeed1))
	if err != nil {
		t.Fatal(err)
	}
	ref := filepath.Join(t.TempDir(), "ref")
	if err := k.Save(ref); err != nil {
		t.Fatal(err)
	}
	full, err := os.ReadFile(ref)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var partial atomic.Int64
	for i := range 100 {
		path := filepath.Join(dir, "k"+string(rune('a'+i%26))+string(rune('a'+i/26)))
		var stop atomic.Bool
		done := make(chan struct{})
		go func() {
			defer close(done)
			for !stop.Load() {
				if b, err := os.ReadFile(path); err == nil && !bytes.Equal(b, full) {
					partial.Add(1)
				}
			}
		}()
		err := k.Save(path)
		stop.Store(true)
		<-done
		if err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, full) {
			t.Fatalf("saved file differs: %v", err)
		}
	}
	if n := partial.Load(); n != 0 {
		t.Errorf("a reader saw an empty or partial key file %d times", n)
	}
}

// dirNames lists the names in dir.
func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

// TestSaveInterrupted: a Save stopped after writing its temporary file and
// before linking it creates no key file and cleans up after itself.
func TestSaveInterrupted(t *testing.T) {
	k, err := NodeKeyFromSeed(unhex(t, vecSeed1))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "node.key")
	var sawTmp string
	testHookSaveBeforeLink = func(tmp string) error {
		sawTmp = tmp
		fi, err := os.Stat(tmp)
		if err != nil {
			t.Errorf("temporary file: %v", err)
		} else if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Errorf("temporary file has mode %v, want 0600", fi.Mode().Perm())
		}
		if filepath.Dir(tmp) != dir {
			t.Errorf("temporary file %s not in %s", tmp, dir)
		}
		return errors.New("simulated crash")
	}
	err = k.Save(path)
	testHookSaveBeforeLink = nil
	if err == nil {
		t.Fatal("interrupted Save succeeded")
	}
	if sawTmp == "" {
		t.Fatal("hook not called")
	}
	if names := dirNames(t, dir); len(names) != 0 {
		t.Errorf("interrupted Save left %v", names)
	}
	if err := k.Save(path); err != nil {
		t.Fatalf("Save after an interrupted one: %v", err)
	}
	if names := dirNames(t, dir); len(names) != 1 || names[0] != "node.key" {
		t.Errorf("directory after Save: %v", names)
	}
}

// TestSaveLeftovers documents what Save and LoadNodeKey do with what a crash
// can leave behind: a temporary file of an interrupted Save is ignored; an
// empty key file (from an older non-atomic writer) is reported by LoadNodeKey
// with ErrKeyFileEmpty and never overwritten by Save.
func TestSaveLeftovers(t *testing.T) {
	k, err := NodeKeyFromSeed(unhex(t, vecSeed1))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "node.key")
	leftover := filepath.Join(dir, ".node.key"+saveTempPrefix+"123")
	if err := os.WriteFile(leftover, []byte("-----BEGIN PRIV"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := k.Save(path); err != nil {
		t.Fatalf("Save with a leftover temporary file: %v", err)
	}
	if l, err := LoadNodeKey(path); err != nil || l.NodeID() != k.NodeID() {
		t.Fatalf("LoadNodeKey after Save next to a leftover: %v", err)
	}

	empty := filepath.Join(dir, "empty.key")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNodeKey(empty); !errors.Is(err, ErrKeyFileEmpty) {
		t.Errorf("LoadNodeKey of an empty file: %v, want ErrKeyFileEmpty", err)
	}
	if err := k.Save(empty); !errors.Is(err, fs.ErrExist) {
		t.Errorf("Save over an empty file: %v, want ErrExist", err)
	}
	if b, _ := os.ReadFile(empty); len(b) != 0 {
		t.Errorf("Save changed the empty file")
	}
	// The documented recovery: remove it, then save.
	if err := os.Remove(empty); err != nil {
		t.Fatal(err)
	}
	if err := k.Save(empty); err != nil {
		t.Errorf("Save after removing the empty file: %v", err)
	}

	// A dangling symbolic link at path is not followed or replaced.
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(filepath.Join(dir, "target"), link); err == nil {
		if err := k.Save(link); !errors.Is(err, fs.ErrExist) {
			t.Errorf("Save through a dangling symlink: %v, want ErrExist", err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "target")); err == nil {
			t.Errorf("Save created the symlink's target")
		}
	}
}
