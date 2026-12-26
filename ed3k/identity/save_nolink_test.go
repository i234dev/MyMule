package identity

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// Without hard links (FAT, some network folders) the key is saved all the
// same, and never over another file.
func TestSaveWithoutHardLinks(t *testing.T) {
	old := linkFile
	linkFile = func(string, string) error { return errors.ErrUnsupported }
	defer func() { linkFile = old }()
	key, err := GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "node.key")
	if err := key.Save(path); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadNodeKey(path); err != nil || got.NodeID() != key.NodeID() {
		t.Fatal(err)
	}
	if err := key.Save(path); !errors.Is(err, fs.ErrExist) {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatal("temporary files left:", entries)
	}
}
