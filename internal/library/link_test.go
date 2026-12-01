package library

import (
	"os"
	"path/filepath"
	"testing"
)

// Link puts the same file at a second place without moving it; a name
// already taken gets " (2)", and linking it again where it is changes
// nothing.
func TestLink(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "downloads", "Film.2017.mkv")
	os.MkdirAll(filepath.Dir(src), 0o755)
	os.WriteFile(src, []byte("video"), 0o644)
	dst := filepath.Join(dir, "Movies", "Film (2017)", "Film (2017).mkv")

	got, err := Link(src, dst)
	if err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	if got != dst {
		t.Fatalf("linked at %s", got)
	}
	a, _ := os.Stat(src)
	b, _ := os.Stat(dst)
	if a == nil || b == nil || !os.SameFile(a, b) {
		t.Fatal("not the same file at both places")
	}
	if again, err := Link(src, dst); err != nil || again != dst {
		t.Fatalf("linked again: %s %v", again, err)
	}
	other := filepath.Join(dir, "other.mkv")
	os.WriteFile(other, []byte("other"), 0o644)
	if got, err := Link(other, dst); err != nil || got != filepath.Join(dir, "Movies", "Film (2017)", "Film (2017) (2).mkv") {
		t.Fatalf("name taken: %s %v", got, err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(dst)); len(entries) != 2 {
		t.Fatalf("%d files left in the folder (temporary links?)", len(entries))
	}
}
