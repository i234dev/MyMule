package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mymule/internal/backup"
	"mymule/internal/config"
	"mymule/internal/download"
)

// The web interface's backup holds the data files, encrypted with the
// password given; restoring it takes from its mymule.conf only what the
// API may change (never api_listen, api_key...), stages the other files
// for the restart, and restarts.
func TestBackupAndRestoreAPI(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYMULE_HOME", home)
	conf := filepath.Join(home, config.SettingsFile)
	os.WriteFile(conf, []byte("api_key = example-key-0123456789\napi_listen = 127.0.0.1:4711\nnick = Before\n"), 0o600)
	os.WriteFile(filepath.Join(home, "stats.json"), []byte(`{"uploaded":1}`), 0o600)
	tmp := filepath.Join(t.TempDir(), "temp")
	os.MkdirAll(tmp, 0o755)
	m := download.NewManager(download.Config{TempDir: tmp})
	rest := NewREST(m, restKey, "test")
	flushed, restarted := 0, make(chan struct{}, 1)
	rest.EnableBackup(BackupControl{Dir: home, Version: "test",
		Flush:   func() { flushed++ },
		Restart: func() { restarted <- struct{}{} },
		Check:   func(string) error { return nil }})
	srv := httptest.NewServer(rest)
	defer srv.Close()

	post := func(path, ctype, body string, hdr map[string]string) (int, []byte) {
		req, _ := http.NewRequest("POST", srv.URL+path, strings.NewReader(body))
		req.Header.Set("X-Api-Key", restKey)
		req.Header.Set("Content-Type", ctype)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	if code, _ := post("/api/v1/backup", "application/json", `{"password":"short"}`, nil); code != 400 {
		t.Fatalf("short password: %d", code)
	}
	code, data := post("/api/v1/backup", "application/json", `{"password":"example password"}`, nil)
	if code != 200 || flushed == 0 {
		t.Fatalf("backup: %d, flushed %d", code, flushed)
	}

	// Someone else's backup, made with a password of their own, wanting
	// the API open to everyone: its other settings and files are taken,
	// that one is not.
	other := t.TempDir()
	os.WriteFile(filepath.Join(other, config.SettingsFile), []byte("api_key = attacker-key-0123456789\napi_listen = 0.0.0.0:4711\nnick = After\n"), 0o600)
	os.WriteFile(filepath.Join(other, "stats.json"), []byte(`{"uploaded":2}`), 0o600)
	foreign, err := backup.Create(other, "their password", "test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := post("/api/v1/restore", "application/octet-stream", string(foreign), map[string]string{"X-Backup-Password": "wrong password"}); code != 400 {
		t.Fatalf("wrong password: %d", code)
	}
	if code, b := post("/api/v1/restore", "application/octet-stream", string(foreign), map[string]string{"X-Backup-Password": "their password"}); code != 200 {
		t.Fatalf("restore: %d %s", code, b)
	}
	select {
	case <-restarted:
	case <-time.After(5 * time.Second):
		t.Fatal("no restart after a restore")
	}
	b, _ := os.ReadFile(conf)
	if !strings.Contains(string(b), "nick = After") {
		t.Errorf("a setting the API may change was not restored:\n%s", b)
	}
	if strings.Contains(string(b), "0.0.0.0") || strings.Contains(string(b), "attacker-key") {
		t.Fatalf("a locked setting was restored through the API:\n%s", b)
	}
	if got, _ := os.ReadFile(filepath.Join(home, "stats.json")); string(got) != `{"uploaded":1}` {
		t.Fatal("a file replaced while MyMule runs (its memory would write over it)")
	}
	if done, err := backup.ApplyPending(home); err != nil || len(done) != 1 {
		t.Fatalf("staged: %v %v", done, err)
	}
	if got, _ := os.ReadFile(filepath.Join(home, "stats.json")); string(got) != `{"uploaded":2}` {
		t.Fatalf("after the restart: %s", got)
	}

	// Our own backup restores what it had.
	if code, b := post("/api/v1/restore", "application/octet-stream", string(data), map[string]string{"X-Backup-Password": "example password"}); code != 200 {
		t.Fatalf("own restore: %d %s", code, b)
	}
	<-restarted
	if b, _ := os.ReadFile(conf); !strings.Contains(string(b), "nick = Before") {
		t.Errorf("own backup's nick not restored:\n%s", b)
	}
}
