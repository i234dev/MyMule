package update

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	oldVersion = "1.3.10"
	newVersion = "1.3.11"
	oldBinary  = "old executable"
	newBinary  = "new executable"
)

func makeArchive(t *testing.T, name, entry, data string) []byte {
	t.Helper()
	var b bytes.Buffer
	var w io.Closer
	if strings.HasSuffix(name, ".zip") {
		z := zip.NewWriter(&b)
		out, err := z.Create(entry)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := out.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
		w = z
	} else {
		gz := gzip.NewWriter(&b)
		tr := tar.NewWriter(gz)
		if err := tr.WriteHeader(&tar.Header{Name: entry, Mode: 0o755, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
		if err := tr.Close(); err != nil {
			t.Fatal(err)
		}
		w = gz
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func testInstaller(t *testing.T) *Installer {
	t.Helper()
	dir := t.TempDir()
	exe := filepath.Join(dir, "mymule")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	if err := os.WriteFile(exe, []byte(oldBinary), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	in := &Installer{
		Current: oldVersion, Exe: exe, DataDir: dir, Context: ctx,
		inContainer: func() bool { return false },
		SelfTest: func(ctx context.Context, path, version string) error {
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if string(b) != newBinary || version != newVersion {
				return errors.New("unexpected candidate")
			}
			return nil
		},
	}
	t.Cleanup(func() {
		cancel()
		in.Close()
	})
	return in
}

func serveRelease(t *testing.T, in *Installer, fault string, onSums func(*http.Request)) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	name, err := AssetName(newVersion, in.goos(), in.arch())
	if err != nil {
		t.Fatal(err)
	}
	entry := strings.TrimSuffix(strings.TrimSuffix(name, ".tar.gz"), ".zip") + "/mymule"
	if in.goos() == "windows" {
		entry += ".exe"
	}
	if fault == "missing binary" {
		entry += ".txt"
	}
	archive := makeArchive(t, name, entry, newBinary)
	sums := []byte(fmt.Sprintf("%x  %s\n", sha256.Sum256(archive), name))
	sig := ed25519.Sign(priv, sums)
	if fault == "signature" {
		sig[0] ^= 1
	}
	if fault == "archive digest" {
		archive[0] ^= 1
	}
	prefix := "/v" + newVersion + "/"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case prefix + "SHA256SUMS":
			if onSums != nil {
				onSums(req)
			}
			w.Write(sums)
		case prefix + "SHA256SUMS.sig":
			if fault == "missing signature" {
				http.NotFound(w, req)
			} else {
				fmt.Fprintln(w, base64.StdEncoding.EncodeToString(sig))
			}
		case prefix + name:
			w.Write(archive)
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(srv.Close)
	in.Key, in.Base, in.Client = pub, srv.URL+"/", srv.Client()
}

func waitUpdate(t *testing.T, in *Installer) State {
	t.Helper()
	in.mu.Lock()
	done := in.done
	in.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("installation did not finish")
		}
	}
	return in.Status()
}

func checkFile(t *testing.T, path, want string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil || string(b) != want {
		t.Fatalf("%s: got %q, %v; want %q", path, b, err, want)
	}
}

func checkAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s: want absent, got %v", path, err)
	}
}

func TestInstallSignedRelease(t *testing.T) {
	for _, goos := range []string{"linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			in := testInstaller(t)
			in.GOOS, in.Arch = goos, "amd64"
			serveRelease(t, in, "", nil)
			restarts := make(chan struct{}, 1)
			in.Restart = func() { restarts <- struct{}{} }
			if err := in.Start("v" + newVersion); err != nil {
				t.Fatal(err)
			}
			if st := waitUpdate(t, in); st.Step != StepRestarting || st.Version != newVersion {
				t.Fatalf("state: %+v", st)
			}
			select {
			case <-restarts:
			default:
				t.Fatal("restart was not requested")
			}
			checkFile(t, in.Exe, newBinary)
			checkFile(t, in.Exe+".old", oldBinary)
			m, err := readMarker(in.DataDir)
			if err != nil || m.From != oldVersion || m.To != newVersion || m.Starts != 0 {
				t.Fatalf("marker = %+v, %v", m, err)
			}
			if err := in.Start(newVersion); err == nil {
				t.Fatal("another installation was accepted during restart")
			}
			next := &Installer{Current: newVersion, Exe: in.Exe, DataDir: in.DataDir, inContainer: in.inContainer, GOOS: goos, Arch: "amd64"}
			if err := next.Start("1.3.12"); err == nil || !strings.Contains(err.Error(), "previous update") {
				t.Fatalf("update accepted during the health trial: %v", err)
			}
		})
	}
}

func TestInstallFailureLeavesExecutable(t *testing.T) {
	for _, tc := range []struct{ fault, want string }{
		{"signature", "not signed"},
		{"missing signature", "SHA256SUMS.sig"},
		{"archive digest", "does not match"},
		{"missing binary", "is not in"},
		{"self test", "cannot run"},
		{"marker", "update.json"},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			in := testInstaller(t)
			in.GOOS, in.Arch = "linux", "amd64"
			serveRelease(t, in, tc.fault, nil)
			if tc.fault == "self test" {
				in.SelfTest = func(context.Context, string, string) error { return errors.New("cannot run") }
			}
			if tc.fault == "marker" {
				in.SelfTest = func(context.Context, string, string) error {
					return os.Mkdir(filepath.Join(in.DataDir, markerFile), 0o700)
				}
			}
			in.Restart = func() { t.Error("unexpected restart") }
			if err := in.Start(newVersion); err != nil {
				t.Fatal(err)
			}
			if st := waitUpdate(t, in); st.Step != StepFailed || !strings.Contains(st.Error, tc.want) {
				t.Fatalf("state: %+v, want error containing %q", st, tc.want)
			}
			checkFile(t, in.Exe, oldBinary)
			checkAbsent(t, in.Exe+".old")
			if tc.fault != "marker" {
				checkAbsent(t, filepath.Join(in.DataDir, markerFile))
			}
			left, err := filepath.Glob(filepath.Join(filepath.Dir(in.Exe), ".mymule-update-*"))
			if err != nil || len(left) != 0 {
				t.Fatalf("leftover staging files: %v (%v)", left, err)
			}
		})
	}
}

func TestInstallStartGuards(t *testing.T) {
	in := testInstaller(t)
	in.GOOS, in.Arch = "linux", "amd64"
	for _, version := range []string{oldVersion, "1.3.9", "invalid"} {
		if err := in.Start(version); err == nil {
			t.Fatalf("accepted version %q", version)
		}
	}
	downloading := make(chan struct{})
	resume := make(chan struct{})
	serveRelease(t, in, "", func(req *http.Request) {
		close(downloading)
		select {
		case <-resume:
		case <-req.Context().Done():
		}
	})
	defer close(resume)
	if err := in.Start(newVersion); err != nil {
		t.Fatal(err)
	}
	select {
	case <-downloading:
	case <-time.After(5 * time.Second):
		t.Fatal("download did not start")
	}
	if err := in.Start(newVersion); err == nil {
		t.Fatal("another installation was accepted")
	}
}

func TestInstallCanceledBeforeSwap(t *testing.T) {
	in := testInstaller(t)
	in.GOOS, in.Arch = "linux", "amd64"
	serveRelease(t, in, "", nil)
	ctx, cancel := context.WithCancel(in.Context)
	defer cancel()
	in.Context = ctx
	in.SelfTest = func(context.Context, string, string) error {
		cancel()
		return nil
	}
	in.Restart = func() { t.Error("unexpected restart") }
	if err := in.Start(newVersion); err != nil {
		t.Fatal(err)
	}
	if st := waitUpdate(t, in); st.Step != StepFailed || !strings.Contains(st.Error, "canceled") {
		t.Fatalf("state: %+v", st)
	}
	checkFile(t, in.Exe, oldBinary)
	checkAbsent(t, filepath.Join(in.DataDir, markerFile))
}

func TestInstallCheck(t *testing.T) {
	for _, tc := range []struct {
		name, exe, want string
		container       bool
	}{
		{"Homebrew", "Cellar/mymule/1.3.10/bin/mymule", "brew upgrade mymule", false},
		{"Scoop", "scoop/apps/mymule/current/mymule.exe", "scoop update mymule", false},
		{"container", "mymule", "running in a container", true},
		{"unwritable directory", "not-a-directory/mymule", "cannot write", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := testInstaller(t)
			in.GOOS, in.Arch = "linux", "amd64"
			if err := os.WriteFile(filepath.Join(in.DataDir, "not-a-directory"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			in.Exe = filepath.Join(in.DataDir, filepath.FromSlash(tc.exe))
			in.inContainer = func() bool { return tc.container }
			if st := in.Status(); st.Can || !strings.Contains(st.Why, tc.want) {
				t.Fatalf("state: %+v, want %q", st, tc.want)
			}
		})
	}
}

func TestAfterStartAndConfirm(t *testing.T) {
	for _, action := range []string{"rollback", "confirm", "other version"} {
		t.Run(action, func(t *testing.T) {
			in := testInstaller(t)
			if err := os.Rename(in.Exe, in.Exe+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(in.Exe, []byte(newBinary), 0o755); err != nil {
				t.Fatal(err)
			}
			dir, exe := in.DataDir, in.Exe
			if err := writeMarker(dir, marker{From: oldVersion, To: newVersion, Exe: exe, Old: exe + ".old"}); err != nil {
				t.Fatal(err)
			}
			switch action {
			case "rollback":
				for start := 1; start <= MaxStarts; start++ {
					if rolled, err := AfterStart(dir, exe, newVersion); rolled || err != nil {
						t.Fatalf("start %d: rolled back %v, err %v", start, rolled, err)
					}
					if m, err := readMarker(dir); err != nil || m.Starts != start {
						t.Fatalf("marker: %+v, %v", m, err)
					}
				}
				if rolled, err := AfterStart(dir, exe, newVersion); !rolled || err != nil {
					t.Fatalf("rolled back %v, err %v", rolled, err)
				}
				checkFile(t, exe, oldBinary)
				checkFile(t, exe+".failed", newBinary)
				// The old version, started again, deletes the one that
				// failed, and the web interface is told what happened.
				in.Exe, in.Current = exe, oldVersion
				if rolled, err := AfterStart(dir, exe, oldVersion); rolled || err != nil {
					t.Fatalf("old version start: rolled back %v, err %v", rolled, err)
				}
				checkAbsent(t, exe+".failed")
				st := in.Status()
				if st.Step != StepFailed || st.Version != newVersion || !strings.Contains(st.Error, "did not start") {
					t.Fatalf("status after a rollback: %+v", st)
				}
			case "confirm":
				if err := Confirm(dir, exe+".other", newVersion); err != nil {
					t.Fatal(err)
				}
				checkFile(t, exe+".old", oldBinary)
				if err := Confirm(dir, exe, "v"+newVersion); err != nil {
					t.Fatal(err)
				}
				checkFile(t, exe, newBinary)
			case "other version":
				if rolled, err := AfterStart(dir, exe, oldVersion); rolled || err != nil {
					t.Fatalf("rolled back %v, err %v", rolled, err)
				}
			}
			checkAbsent(t, exe+".old")
			checkAbsent(t, filepath.Join(dir, markerFile))
		})
	}
}

func TestAssetName(t *testing.T) {
	for _, tc := range []struct{ os, arch, suffix string }{
		{"windows", "amd64", "windows-amd64.zip"}, {"windows", "arm64", "windows-arm64.zip"},
		{"linux", "amd64", "linux-amd64.tar.gz"}, {"linux", "arm64", "linux-arm64.tar.gz"},
		{"linux", "armv7", "linux-armv7.tar.gz"}, {"darwin", "amd64", "darwin-amd64.tar.gz"},
		{"darwin", "arm64", "darwin-arm64.tar.gz"}, {"freebsd", "amd64", "freebsd-amd64.tar.gz"},
	} {
		want := "mymule-v" + newVersion + "-" + tc.suffix
		if got, err := AssetName("v"+newVersion, tc.os, tc.arch); got != want || err != nil {
			t.Errorf("%s/%s: %q, %v; want %q", tc.os, tc.arch, got, err, want)
		}
	}
	if _, err := AssetName(newVersion, "linux", "armv6"); err == nil {
		t.Error("accepted unsupported armv6")
	}
}

func TestReplaceRunningExecutable(t *testing.T) {
	const child = "MYMULE_TEST_RUNNING_EXECUTABLE"
	if os.Getenv(child) == "1" {
		fmt.Println("ready")
		io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}

	in := testInstaller(t)
	original, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in.Exe, b, 0o755); err != nil {
		t.Fatal(err)
	}
	incoming := filepath.Join(in.DataDir, "candidate")
	if err := os.WriteFile(incoming, []byte(newBinary), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, in.Exe, "-test.run=^TestReplaceRunningExecutable$")
	cmd.Env = append(os.Environ(), child+"=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stdin.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	}()
	ready := bufio.NewScanner(stdout)
	if !ready.Scan() || ready.Text() != "ready" {
		t.Fatalf("child did not start: %q, %v", ready.Text(), ready.Err())
	}
	if err := replaceExecutable(in.Exe, incoming, in.Exe+".old"); err != nil {
		t.Fatal(err)
	}
	checkFile(t, in.Exe, newBinary)
	got, err := os.ReadFile(in.Exe + ".old")
	if err != nil || !bytes.Equal(got, b) {
		t.Fatalf("running binary was not preserved: %v", err)
	}
}
