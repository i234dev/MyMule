// Test-only shim for internal/testenv (GOROOT-private), limited to what the
// generated crypto/tls tests use. Each helper keeps upstream's observable
// behaviour for this module: SetGODEBUG appends to $GODEBUG for the test,
// the Must* helpers skip under the same conditions as upstream (MustHaveSource
// never skips: the sources being tested are in this module), and Command /
// Executable run the current test binary like upstream (without upstream's
// extra timeout bookkeeping, which only shortens hung tests).
package testenv

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"testing"
)

// SetGODEBUG appends v to $GODEBUG for the duration of the test.
func SetGODEBUG(t testing.TB, v string) {
	t.Helper()
	t.Setenv("GODEBUG", os.Getenv("GODEBUG")+","+v)
}

// CPUIsSlow reports whether the CPU running the test is suspected to be slow.
func CPUIsSlow() bool {
	switch runtime.GOARCH {
	case "arm", "mips", "mipsle", "mips64", "mips64le", "wasm":
		return true
	}
	return false
}

// MustHaveExternalNetwork skips the test if external network is unavailable
// (on js/wasip1 or in -short mode), like upstream.
func MustHaveExternalNetwork(t testing.TB) {
	t.Helper()
	if runtime.GOOS == "js" || runtime.GOOS == "wasip1" {
		t.Skipf("skipping test: no external network on %s", runtime.GOOS)
	}
	if testing.Short() {
		t.Skipf("skipping test: no external network in -short mode")
	}
}

// MustHaveSource is satisfied: the package sources are part of this module.
func MustHaveSource(t testing.TB) {}

// MustHaveExec skips the test if subprocesses cannot be started.
func MustHaveExec(t testing.TB) {
	t.Helper()
	switch runtime.GOOS {
	case "js", "wasip1", "ios":
		t.Skipf("skipping test: cannot exec subprocess on %s", runtime.GOOS)
	}
}

// Executable returns the path of the current test binary.
func Executable(t testing.TB) string {
	t.Helper()
	MustHaveExec(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable error: %v", err)
	}
	return exe
}

// Command is like exec.Command, skipping the test if exec is unsupported.
func Command(t testing.TB, name string, args ...string) *exec.Cmd {
	t.Helper()
	MustHaveExec(t)
	return exec.CommandContext(context.Background(), name, args...)
}
