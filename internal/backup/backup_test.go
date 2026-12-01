package backup

import (
	"archive/zip"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const pw = "correct horse battery"

func dataDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string]string{
		"mymule.conf":  "nick = Example\napi_key = example-key-0123456789\n",
		"userhash.dat": "0123456789abcdef",
		"stats.json":   `{"uploaded":123}`,
		"wanted.json":  `[]`,
		// Not in a backup: the log, a partial download, the session key.
		"mymule.log": "log", "AB.part": "data", "sign.key": "secret",
	} {
		os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600)
	}
	return dir
}

// A backup holds the data files (not the log, partial downloads or the
// session key), opens with its password, and restores them.
func TestRoundTrip(t *testing.T) {
	dir := dataDir(t)
	b, err := Create(dir, pw, "1.3.12", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("example-key")) || bytes.Contains(b, []byte("Example")) {
		t.Fatal("the backup is readable without the password")
	}
	c, err := Open(b, pw)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Files) != 4 || string(c.Files["stats.json"]) != `{"uploaded":123}` || c.Manifest.Version != "1.3.12" {
		t.Fatalf("files %v, manifest %+v", keys(c.Files), c.Manifest)
	}
	for _, name := range []string{"mymule.log", "AB.part", "sign.key"} {
		if _, ok := c.Files[name]; ok {
			t.Errorf("%s in the backup", name)
		}
	}
	to := t.TempDir()
	if err := Write(to, c.Files); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(to, "userhash.dat")); string(got) != "0123456789abcdef" {
		t.Fatalf("restored %q", got)
	}
}

// Without the password a backup cannot be read, and any change to it, by
// one bit anywhere, makes it refused.
func TestTamperAndPassword(t *testing.T) {
	b, err := Create(dataDir(t), pw, "1.3.12", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(b, "wrong password!"); !errors.Is(err, ErrPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	for _, i := range []int{len(magic), len(magic) + saltSize, len(magic) + saltSize + 12, len(b) / 2, len(b) - 1} {
		changed := append([]byte{}, b...)
		changed[i] ^= 1
		if _, err := Open(changed, pw); !errors.Is(err, ErrPassword) {
			t.Errorf("byte %d changed: %v", i, err)
		}
	}
	if _, err := Open(b[:len(b)-1], pw); !errors.Is(err, ErrPassword) {
		t.Errorf("cut: %v", err)
	}
	if _, err := Open([]byte("PK\x03\x04 not a backup"), pw); err == nil || errors.Is(err, ErrPassword) {
		t.Errorf("not a backup: %v", err)
	}
	if _, err := Create(t.TempDir(), "short", "1", time.Now()); err == nil {
		t.Error("a short password taken")
	}
}

// A backup made with the right password but holding something that is not
// a MyMule file (a path, a program) is refused.
func TestForeignFilesRefused(t *testing.T) {
	for _, name := range []string{"../evil.sh", "/etc/passwd", "mymule", "sign.key", "sub/stats.json"} {
		var z bytes.Buffer
		zw := zip.NewWriter(&z)
		w, _ := zw.Create(name)
		w.Write([]byte("x"))
		w, _ = zw.Create(manifestFile)
		w.Write([]byte(`{"format":1,"files":["` + name + `"]}`))
		zw.Close()
		b, err := seal(z.Bytes(), pw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Open(b, pw); err == nil {
			t.Errorf("%s taken", name)
		}
	}
}

// A restore staged while MyMule runs is applied when it starts, once.
func TestStageAndApply(t *testing.T) {
	dir := dataDir(t)
	if err := Stage(dir, map[string][]byte{"stats.json": []byte(`{"uploaded":999}`)}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "stats.json")); string(got) != `{"uploaded":123}` {
		t.Fatal("changed before the restart")
	}
	done, err := ApplyPending(dir)
	if err != nil || len(done) != 1 {
		t.Fatalf("applied %v, %v", done, err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "stats.json")); string(got) != `{"uploaded":999}` {
		t.Fatalf("after: %s", got)
	}
	if done, err := ApplyPending(dir); err != nil || len(done) != 0 {
		t.Fatalf("applied again: %v, %v", done, err)
	}
	if err := Stage(dir, map[string][]byte{"../x": nil}); err == nil {
		t.Fatal("a foreign file staged")
	}
}

func keys(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
