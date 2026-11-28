package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fuzzFolders: with a check that refuses every folder, an accepted change
// may only leave folders that were already there (in mymule.conf, or the
// defaults inside the data folder): no way of writing a folder gets
// around the check.
func fuzzFolders(t *testing.T, key, value string, allowQuotes bool) {
	if len(value) > 256 || strings.ContainsFunc(value, func(r rune) bool { return r < 32 || r == 0x7f }) {
		return
	}
	if !allowQuotes && strings.Contains(value, `"`) {
		return
	}
	home := t.TempDir()
	t.Setenv("MYMULE_HOME", home)
	prev := filepath.Join(t.TempDir(), "configured")
	os.WriteFile(filepath.Join(home, SettingsFile), []byte("api_key = example-key-0123456789\ndownload_dir = "+prev+"\n"), 0o600)
	reject := func(string) error { return errors.New("refused") }
	if err := UpdateSettings(map[string]string{key: value}, reject); err != nil {
		return
	}
	s, err := LoadSettings()
	if err != nil {
		return
	}
	ok := func(d string) bool {
		d = filepath.Clean(d)
		return d == prev || inside(d, home)
	}
	for _, d := range append([]string{s.TempDir, s.DownloadDir}, s.SharedDirs...) {
		if !ok(d) {
			t.Fatalf("%s = %q accepted without a check: folder %q", key, value, d)
		}
	}
}

// inside reports whether p is dir or inside it.
func inside(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

var folderKeys = []string{"temp_dir", "download_dir", "shared_dirs"}

// FuzzFolderCheck: any value for a folder setting, quotes included.
func FuzzFolderCheck(f *testing.F) {
	for _, s := range []string{"temp", "/etc", "../x", "a; /etc", "videos", "./../.."} {
		f.Add(uint8(0), s)
		f.Add(uint8(2), s)
	}
	f.Fuzz(func(t *testing.T, k uint8, value string) {
		fuzzFolders(t, folderKeys[int(k)%3], value, true)
	})
}

// FuzzFolderCheckNoQuotes: the same without quotes, so the fuzzer spends
// its time on paths (.., ;, spaces) instead.
func FuzzFolderCheckNoQuotes(f *testing.F) {
	for _, s := range []string{"temp", "/etc", "../x", "a; /etc", "videos", "./../..", " /etc ", "temp/../../x"} {
		f.Add(uint8(0), s)
		f.Add(uint8(1), s)
		f.Add(uint8(2), s)
	}
	f.Fuzz(func(t *testing.T, k uint8, value string) {
		fuzzFolders(t, folderKeys[int(k)%3], value, false)
	})
}
