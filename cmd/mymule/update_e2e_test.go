//go:build !windows

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The whole update, as the web interface's button does it: MyMule 1.0.0
// runs as a daemon, finds 1.0.1 offered (a fake release server, its files
// signed with a test key), installs it when asked, stops cleanly and
// starts again (same process on Unix) as 1.0.1, which keeps the old
// binary until it has run for a while.
//
// Both versions are built with the release server's address and the test
// key set by the linker (see internal/update/testbuild.go).
func TestUpdateEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds MyMule twice")
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skipf("no release archive name for %s here", runtime.GOARCH)
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command to build MyMule with")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// The release server: GitHub's latest-release API and download area.
	var mu sync.Mutex
	files := map[string][]byte{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /latest", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"tag_name":"v1.0.1","html_url":"https://github.com/i234dev/MyMule/releases/tag/v1.0.1","published_at":"2026-12-01T00:00:00Z"}`)
	})
	mux.HandleFunc("GET /download/v1.0.1/{name}", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		b, ok := files[r.PathValue("name")]
		mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	build := func(version, out string) {
		t.Helper()
		pkg := "mymule/internal/update."
		flags := strings.Join([]string{
			"-X main.version=" + version,
			"-X " + pkg + "testLatestURL=" + srv.URL + "/latest",
			"-X " + pkg + "testDownloadBase=" + srv.URL + "/download/",
			"-X " + pkg + "testPublicKey=" + base64.StdEncoding.EncodeToString(pub),
			"-X " + pkg + "testFirstCheck=1s",
		}, " ")
		cmd := exec.Command(goBin, "build", "-o", out, "-ldflags", flags, ".")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("building %s: %v\n%s", version, err, b)
		}
	}
	work := t.TempDir()
	newBin := filepath.Join(work, "new", "mymule")
	build("1.0.1", newBin)

	// The release's files: the archive, SHA256SUMS and its signature.
	name := "mymule-v1.0.1-" + runtime.GOOS + "-" + runtime.GOARCH + ".tar.gz"
	exe, _ := os.ReadFile(newBin)
	var tgz bytes.Buffer
	gz := gzip.NewWriter(&tgz)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: strings.TrimSuffix(name, ".tar.gz") + "/mymule", Mode: 0o755, Size: int64(len(exe)), Typeflag: tar.TypeReg})
	tw.Write(exe)
	tw.Close()
	gz.Close()
	sum := sha256.Sum256(tgz.Bytes())
	sums := []byte(hex.EncodeToString(sum[:]) + "  " + name + "\n")
	mu.Lock()
	files[name] = tgz.Bytes()
	files["SHA256SUMS"] = sums
	files["SHA256SUMS.sig"] = []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, sums)) + "\n")
	mu.Unlock()

	// MyMule 1.0.0 in a folder of its own, with nothing that goes out to
	// the network but the update check.
	dir := t.TempDir()
	bin := filepath.Join(dir, "mymule")
	build("1.0.0", bin)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	const key = "example-key-update-test-0123456789"
	conf := strings.Join([]string{
		"api_listen = " + addr, "api_key = " + key, "web_ui = true", "update_check = true",
		"kad = false", "upnp = false", "sharing = false", "server = 127.0.0.1:9", "port = 0",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "mymule.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	logFile, err := os.Create(filepath.Join(work, "daemon.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	daemon := exec.Command(bin, "daemon")
	daemon.Dir = dir
	daemon.Env = append(os.Environ(), "MYMULE_HOME="+dir)
	daemon.Stdout, daemon.Stderr = logFile, logFile
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- daemon.Wait() }()
	defer func() {
		daemon.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(20 * time.Second):
			daemon.Process.Kill()
		}
		if t.Failed() {
			b, _ := os.ReadFile(logFile.Name())
			t.Logf("daemon log:\n%s", b)
		}
	}()

	call := func(method, path, body string, out any) (int, error) {
		req, _ := http.NewRequest(method, "http://"+addr+path, strings.NewReader(body))
		req.Header.Set("X-Api-Key", key)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		if out != nil {
			json.NewDecoder(resp.Body).Decode(out)
		} else {
			io.Copy(io.Discard, resp.Body)
		}
		return resp.StatusCode, nil
	}
	waitFor := func(what string, limit time.Duration, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(limit)
		for !ok() {
			select {
			case err := <-exited:
				t.Fatalf("the daemon ended (%v) waiting for %s", err, what)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("no %s after %s", what, limit)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}

	type status struct {
		Version string
		Update  *struct{ Version string }
		Updater *struct {
			Can  bool
			Why  string
			Step string
		}
	}
	var st status
	waitFor("update offered", 30*time.Second, func() bool {
		st = status{}
		code, err := call("GET", "/api/v1/status", "", &st)
		return err == nil && code == 200 && st.Update != nil && st.Updater != nil
	})
	if st.Version != "1.0.0" || st.Update.Version != "1.0.1" || !st.Updater.Can {
		t.Fatalf("before: version %s, update %+v, updater %+v", st.Version, st.Update, st.Updater)
	}
	if code, err := call("POST", "/api/v1/update", `{"version":"1.0.1"}`, nil); err != nil || code != http.StatusAccepted {
		t.Fatalf("asking for the update: %d %v", code, err)
	}
	waitFor("MyMule 1.0.1 running", 60*time.Second, func() bool {
		var v struct{ Version string }
		code, err := call("GET", "/api/v1/version", "", &v)
		return err == nil && code == 200 && v.Version == "1.0.1"
	})

	// The new binary is in place, the old one kept until the new one has
	// run for update.Healthy, and the restart counted.
	if got, _ := os.ReadFile(bin); !bytes.Equal(got, exe) {
		t.Fatal("the running executable is not the new version")
	}
	if _, err := os.Stat(bin + ".old"); err != nil {
		t.Fatalf("the previous version is not kept: %v", err)
	}
	var m struct {
		To     string
		Starts int
	}
	b, err := os.ReadFile(filepath.Join(dir, "update.json"))
	if err != nil || json.Unmarshal(b, &m) != nil || m.To != "1.0.1" || m.Starts != 1 {
		t.Fatalf("update.json: %s %v", b, err)
	}
	select {
	case err := <-exited:
		t.Fatalf("the daemon process ended (%v): it should have started again in place", err)
	default:
	}
}
