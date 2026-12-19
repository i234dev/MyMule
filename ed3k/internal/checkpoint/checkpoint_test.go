package checkpoint

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"mymule/ed3k/identity"
)

// Only restore state for the original node, network and purpose. An
// invalid checkpoint must leave the caller's current state untouched.
func TestPrivateStateBinding(t *testing.T) {
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	f := File{Key: key, Network: "local", Purpose: "transfer-policy", Path: filepath.Join(t.TempDir(), "state")}
	if err := f.Save(42); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(f.Path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Fatal("state readable outside owner", info.Mode())
	}
	var got int
	if err := f.Load(&got); err != nil || got != 42 {
		t.Fatal(got, err)
	}
	wrongNode, wrongNetwork, wrongPurpose := f, f, f
	wrongNode.Key = other
	wrongNetwork.Network = "another"
	wrongPurpose.Purpose = "kad-index"
	reject := func(t *testing.T, file File) {
		t.Helper()
		value := 99
		if err := file.Load(&value); !errors.Is(err, ErrInvalid) || value != 99 {
			t.Fatalf("restored invalid state: value=%d err=%v", value, err)
		}
	}
	for name, file := range map[string]File{"node": wrongNode, "network": wrongNetwork, "purpose": wrongPurpose} {
		t.Run(name, func(t *testing.T) { reject(t, file) })
	}
	t.Run("truncated", func(t *testing.T) {
		if err := os.Truncate(f.Path, info.Size()-1); err != nil {
			t.Fatal(err)
		}
		reject(t, f)
	})
}
