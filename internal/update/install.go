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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"mymule/internal/fsutil"
)

// Installing a new version from the web interface: the release's files
// are downloaded from GitHub, and taken only if SHA256SUMS carries a
// valid signature by the key below (SHA256SUMS.sig, made by the release
// workflow with a key only it holds) and the archive matches it. The
// binary is then tried (mymule version), put in place of the running one,
// which is kept until the new one has run for a while, and MyMule
// restarts. A new one that keeps failing to start is replaced by the old
// one again (see AfterStart).

// PublicKey checks the signature of releases' SHA256SUMS.
var PublicKey = mustKey("SpT/YnaBVF2OFGOcSrn//25wPUV/KMAq1pMMbM2ZHDI=")

func mustKey(b64 string) ed25519.PublicKey {
	k, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(k) != ed25519.PublicKeySize {
		panic("update: bad public key")
	}
	return ed25519.PublicKey(k)
}

// DownloadBase is where releases' files are.
const DownloadBase = "https://github.com/i234dev/MyMule/releases/download/"

// Limits on what is downloaded.
const (
	maxSums    = 64 << 10
	maxSig     = 1 << 10
	maxArchive = 128 << 20
	maxBinary  = 128 << 20
)

// Steps of an installation, as State.Step says them.
const (
	StepDownloading = "downloading"
	StepInstalling  = "installing"
	StepRestarting  = "restarting"
	StepFailed      = "failed"
)

// State is what the installer is doing, for the web interface.
type State struct {
	Can     bool   `json:"can"`               // this MyMule can update itself
	Why     string `json:"why,omitempty"`     // why not (Can false)
	Version string `json:"version,omitempty"` // being installed, or failed
	Step    string `json:"step,omitempty"`    // see the Step constants; "" idle
	Error   string `json:"error,omitempty"`   // why it failed (Step failed)
}

// Installer installs new versions of the running MyMule.
type Installer struct {
	Current string          // the running version (1.3.10 or v1.3.10)
	Exe     string          // the running executable
	DataDir string          // where update.json is kept (see AfterStart)
	Context context.Context // canceled when the daemon stops
	Log     func(format string, args ...any)
	// Restart is called once the new version is in place: MyMule stops,
	// saving everything, and starts again with it.
	Restart func()

	// For tests: other platform, key, address and HTTP client.
	GOOS, Arch  string
	Key         ed25519.PublicKey
	Base        string
	Client      *http.Client
	SelfTest    func(ctx context.Context, exe, version string) error
	inContainer func() bool

	mu     sync.Mutex
	state  State
	done   chan struct{} // the installation worker, including the restart callback
	closed bool
}

// Status says whether it can install and what it is doing.
func (in *Installer) Status() State {
	in.mu.Lock()
	st := in.state
	closed := in.closed
	in.mu.Unlock()
	if st.Step == "" && in.DataDir != "" {
		// The last update was undone at start (see AfterStart): say so
		// until another one is installed.
		if r, ok := readRollback(in.DataDir); ok {
			st.Step, st.Version = StepFailed, r.Version
			st.Error = fmt.Sprintf("MyMule %s did not start (%d tries); MyMule %s was put back", r.Version, MaxStarts, r.Back)
		}
	}
	if closed || (in.Context != nil && in.Context.Err() != nil) {
		st.Can, st.Why = false, "MyMule is stopping"
	} else if err := in.Check(); err != nil {
		st.Can, st.Why = false, err.Error()
	} else {
		st.Can = true
	}
	return st
}

// Check reports why this MyMule cannot update itself, or nil.
func (in *Installer) Check() error {
	if _, err := AssetName(in.Current, in.goos(), in.arch()); err != nil {
		return err
	}
	exe := in.Exe
	if exe == "" {
		return errors.New("where MyMule runs from is not known")
	}
	if in.DataDir == "" {
		return errors.New("where MyMule keeps its data is not known")
	}
	low := strings.ToLower(filepath.ToSlash(exe))
	switch {
	case strings.Contains(low, "/cellar/") || strings.Contains(low, "/homebrew/") || strings.Contains(low, "/linuxbrew/"):
		return errors.New("installed with Homebrew: update with brew upgrade mymule")
	case strings.Contains(low, "/scoop/apps/"):
		return errors.New("installed with Scoop: update with scoop update mymule")
	}
	container := in.inContainer
	if container == nil {
		container = inContainer
	}
	if container() {
		return errors.New("running in a container: update its image (docker compose pull, then docker compose up -d)")
	}
	if _, err := os.Stat(filepath.Join(in.DataDir, markerFile)); err == nil {
		return errors.New("waiting for the previous update to finish")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("checking for a pending update: %w", err)
	}
	f, err := os.CreateTemp(filepath.Dir(exe), ".mymule-update-*")
	if err != nil {
		return fmt.Errorf("MyMule cannot write in %s, where it runs from", filepath.Dir(exe))
	}
	f.Close()
	if err := os.Remove(f.Name()); err != nil {
		return err
	}
	if _, err := os.Lstat(exe + ".old"); err == nil {
		return errors.New("a previous executable backup is still present")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("checking for an executable backup: %w", err)
	}
	return nil
}

// inContainer reports whether MyMule runs in a Docker (or similar)
// container, where a new binary would be lost with the container.
func inContainer() bool {
	for _, p := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func (in *Installer) goos() string {
	if in.GOOS != "" {
		return in.GOOS
	}
	return runtime.GOOS
}

// arch is the architecture as release files name it: amd64, arm64, armv7.
func (in *Installer) arch() string {
	if in.Arch != "" {
		return in.Arch
	}
	if runtime.GOARCH != "arm" {
		return runtime.GOARCH
	}
	v := "7"
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "GOARM" && s.Value != "" {
				v = strings.SplitN(s.Value, ",", 2)[0]
			}
		}
	}
	return "armv" + v
}

// released are the platforms there are release files for.
var released = map[string]bool{
	"windows/amd64": true, "windows/arm64": true, "linux/amd64": true, "linux/arm64": true,
	"linux/armv7": true, "darwin/amd64": true, "darwin/arm64": true, "freebsd/amd64": true,
}

// AssetName is the name of the release file of version for a platform.
func AssetName(version, goos, arch string) (string, error) {
	if !released[goos+"/"+arch] {
		return "", fmt.Errorf("there are no MyMule releases for %s/%s", goos, arch)
	}
	ext := ".tar.gz"
	if goos == "windows" {
		ext = ".zip"
	}
	return "mymule-v" + strings.TrimPrefix(version, "v") + "-" + goos + "-" + arch + ext, nil
}

// Start installs version in the background. It must be newer than the
// running one; one installation at a time.
func (in *Installer) Start(version string) error {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	if !versionRe.MatchString(version) || !Newer(version, in.Current) {
		return fmt.Errorf("%q is not a newer version than %s", version, strings.TrimPrefix(in.Current, "v"))
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.closed || (in.Context != nil && in.Context.Err() != nil) {
		return errors.New("MyMule is stopping")
	}
	if in.done != nil || in.state.Step == StepRestarting {
		return errors.New("an update is already being installed")
	}
	if err := in.Check(); err != nil {
		return err
	}
	done := make(chan struct{})
	in.done = done
	in.state = State{Version: version, Step: StepDownloading}
	os.Remove(filepath.Join(in.DataDir, rollbackFile))
	go func() {
		defer func() {
			in.mu.Lock()
			in.done = nil
			close(done)
			in.mu.Unlock()
		}()
		parent := in.Context
		if parent == nil {
			parent = context.Background()
		}
		ctx, cancel := context.WithTimeout(parent, 15*time.Minute)
		defer cancel()
		if err := in.install(ctx, version); err != nil {
			in.mu.Lock()
			in.state = State{Version: version, Step: StepFailed, Error: err.Error()}
			in.mu.Unlock()
			in.log("update to %s failed: %v", version, err)
			return
		}
		in.log("updated to %s; restarting", version)
		if in.Restart != nil {
			in.Restart()
		}
	}()
	return nil
}

// Close refuses new requests and waits for an installation already in progress.
// The daemon cancels Context first to interrupt any download or self-test.
func (in *Installer) Close() {
	in.mu.Lock()
	in.closed = true
	done := in.done
	in.mu.Unlock()
	if done != nil {
		<-done
	}
}

func (in *Installer) step(s string) {
	in.mu.Lock()
	in.state.Step = s
	in.mu.Unlock()
}

func (in *Installer) log(format string, args ...any) {
	if in.Log != nil {
		in.Log(format, args...)
	}
}

// install downloads, checks and puts version in place of the running
// executable.
func (in *Installer) install(ctx context.Context, version string) error {
	name, err := AssetName(version, in.goos(), in.arch())
	if err != nil {
		return err
	}
	base := in.Base
	if base == "" {
		base = downloadBase()
	}
	base += "v" + version + "/"
	sums, err := in.get(ctx, base+"SHA256SUMS", maxSums)
	if err != nil {
		return err
	}
	sig, err := in.get(ctx, base+"SHA256SUMS.sig", maxSig)
	if err != nil {
		return fmt.Errorf("%w (releases before 1.3.11 are not signed; update those by hand)", err)
	}
	key := in.Key
	if key == nil {
		key = PublicKey
	}
	if err := VerifySums(key, sums, sig); err != nil {
		return err
	}
	want, err := SumFor(sums, name)
	if err != nil {
		return err
	}
	archive, err := in.get(ctx, base+name, maxArchive)
	if err != nil {
		return err
	}
	if got := sha256.Sum256(archive); !bytes.Equal(got[:], want) {
		return fmt.Errorf("%s does not match SHA256SUMS", name)
	}

	in.step(StepInstalling)
	exeName := "mymule"
	if in.goos() == "windows" {
		exeName = "mymule.exe"
	}
	bin, err := extract(archive, strings.TrimSuffix(strings.TrimSuffix(name, ".zip"), ".tar.gz")+"/"+exeName, name)
	if err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(in.Exe), ".mymule-update-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	newPath := filepath.Join(stage, exeName)
	if err := writeExecutable(newPath, bytes.NewReader(bin)); err != nil {
		return err
	}
	test := in.SelfTest
	if test == nil {
		test = selfTest
	}
	if err := test(ctx, newPath, version); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	oldPath := in.Exe + ".old"
	m := marker{From: strings.TrimPrefix(in.Current, "v"), To: version, Exe: in.Exe, Old: oldPath}
	if err := writeMarker(in.DataDir, m); err != nil {
		return err
	}
	if err := replaceExecutable(in.Exe, newPath, oldPath); err != nil {
		if _, statErr := os.Stat(in.Exe); statErr != nil {
			return err // keep the recovery record if restoring the executable failed
		}
		return errors.Join(err, removeMarker(in.DataDir))
	}
	in.step(StepRestarting)
	return nil
}

// get downloads url, refusing more than max bytes.
func (in *Installer) get(ctx context.Context, url string, max int64) ([]byte, error) {
	client := in.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Minute}
	}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: GitHub answered %s", path.Base(url), resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path.Base(url), err)
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: too big", path.Base(url))
	}
	return b, nil
}

// VerifySums checks sig (base64, as SHA256SUMS.sig has it) on sums.
func VerifySums(key ed25519.PublicKey, sums, sig []byte) error {
	s, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(s) != ed25519.SignatureSize || !ed25519.Verify(key, sums, s) {
		return errors.New("SHA256SUMS is not signed by MyMule's release key: not installed")
	}
	return nil
}

// SumFor finds the SHA-256 of name in sums (sha256sum's format).
func SumFor(sums []byte, name string) ([]byte, error) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			h, err := hex.DecodeString(f[0])
			if err != nil || len(h) != sha256.Size {
				break
			}
			return h, nil
		}
	}
	return nil, fmt.Errorf("SHA256SUMS does not list %s", name)
}

// extract returns the file at inside (dir/mymule) from a .tar.gz or .zip.
func extract(archive []byte, inside, name string) ([]byte, error) {
	if strings.HasSuffix(name, ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if f.Name != inside {
				continue
			}
			if f.UncompressedSize64 > maxBinary {
				return nil, errors.New("the program in the archive is too big")
			}
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			return readMax(rc)
		}
		return nil, fmt.Errorf("%s is not in %s", inside, name)
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("%s is not in %s", inside, name)
		}
		if err != nil {
			return nil, err
		}
		if h.Name == inside && h.Typeflag == tar.TypeReg {
			return readMax(tr)
		}
	}
}

func readMax(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxBinary+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBinary {
		return nil, errors.New("the program in the archive is too big")
	}
	return b, nil
}

func writeExecutable(p string, src io.Reader) error {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, src); err != nil {
		f.Close()
		os.Remove(p)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(p)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(p)
		return err
	}
	return nil
}

// selfTest runs "exe version" and checks that it says version: the new
// binary runs on this computer.
func selfTest(ctx context.Context, exe, version string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, exe, "version").Output()
	if err != nil {
		return fmt.Errorf("the new version does not run here: %w", err)
	}
	first, _, _ := strings.Cut(string(out), "\n")
	if f := strings.Fields(first); len(f) < 2 || strings.TrimPrefix(f[1], "v") != version {
		return fmt.Errorf("the new version says it is %q", strings.TrimSpace(first))
	}
	return nil
}

// ---- after a restart ----

// markerFile, in the data folder, says an update was just installed.
const markerFile = "update.json"

type marker struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Exe       string `json:"exe"`
	Old       string `json:"old"`
	Starts    int    `json:"starts"`
	Confirmed bool   `json:"confirmed,omitempty"`
}

// MaxStarts is how many times a new version may start without lasting
// (see Confirm) before the old one is put back.
const MaxStarts = 3

// Healthy is how long a new version must run to be kept.
const Healthy = 2 * time.Minute

func writeMarker(dir string, m marker) error {
	b, _ := json.Marshal(m)
	return fsutil.WriteFile(filepath.Join(dir, markerFile), b, 0o600)
}

func removeMarker(dir string) error {
	err := os.Remove(filepath.Join(dir, markerFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func readMarker(dir string) (marker, error) {
	var m marker
	b, err := os.ReadFile(filepath.Join(dir, markerFile))
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, err
	}
	if m.To == "" || m.Exe == "" || !samePath(m.Old, m.Exe+".old") {
		return m, errors.New("invalid update record")
	}
	return m, nil
}

func clearUpdate(dir string, m marker) error {
	if err := os.Remove(m.Old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return removeMarker(dir)
}

// AfterStart is called when MyMule starts as a daemon, before anything
// else can fail. Right after an update it counts the starts of the new
// version; past MaxStarts without one lasting (Confirm), the old version
// goes back in place and AfterStart returns true: MyMule must then start
// again (it is the old one now).
func AfterStart(dir, exe, current string) (rolledBack bool, err error) {
	m, err := readMarker(dir)
	if errors.Is(err, os.ErrNotExist) {
		// The version that failed, left by a rollback: it could not be
		// deleted while it was running (Windows), it can now.
		if err := os.Remove(exe + ".failed"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !samePath(exe, m.Exe) {
		return false, nil
	}
	if m.Confirmed || strings.TrimPrefix(current, "v") != m.To {
		// The old version is running (put back by hand?): nothing to do.
		return false, clearUpdate(dir, m)
	}
	m.Starts++
	if m.Starts <= MaxStarts {
		return false, writeMarker(dir, m)
	}
	if _, err := os.Stat(m.Old); err != nil {
		return false, err
	}
	failed := exe + ".failed"
	if err := os.Remove(failed); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := replaceExecutable(exe, m.Old, failed); err != nil {
		return false, err
	}
	b, _ := json.Marshal(rollback{Version: m.To, Back: m.From})
	if err := fsutil.WriteFile(filepath.Join(dir, rollbackFile), b, 0o600); err != nil {
		return true, errors.Join(err, removeMarker(dir))
	}
	return true, removeMarker(dir)
}

// rollbackFile, in the data folder, says the last update was undone, for
// the web interface (see Status).
const rollbackFile = "update-failed.json"

type rollback struct {
	Version string `json:"version"` // the version that did not start
	Back    string `json:"back"`    // the one put back
}

func readRollback(dir string) (rollback, bool) {
	var r rollback
	b, err := os.ReadFile(filepath.Join(dir, rollbackFile))
	if err != nil || json.Unmarshal(b, &r) != nil || r.Version == "" {
		return r, false
	}
	return r, true
}

// Confirm is called once the new version has run for Healthy: it is kept,
// and the old one deleted.
func Confirm(dir, exe, current string) error {
	m, err := readMarker(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !samePath(exe, m.Exe) || strings.TrimPrefix(current, "v") != m.To {
		return nil
	}
	if err := os.Remove(exe + ".failed"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	m.Confirmed = true
	if err := writeMarker(dir, m); err != nil {
		return err
	}
	return clearUpdate(dir, m)
}

func samePath(a, b string) bool {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}
