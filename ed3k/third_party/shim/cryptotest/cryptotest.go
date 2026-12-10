// Test-only shim for crypto/internal/cryptotest (GOROOT-private), limited to
// what the generated crypto/tls tests use.
//
// MustMinimumFIPS140ModuleVersion is upstream's logic over the public
// crypto/fips140.Version, so it skips exactly when upstream would.
//
// RerunWithFIPS140Enforced re-runs a test with GODEBUG=fips140=only, which
// makes the standard library refuse non-approved algorithms. The ed3k fork is
// not a FIPS 140-3 module and never enables its FIPS policy from GODEBUG (see
// shim/fips140tls), so that subprocess cannot test anything meaningful about
// this copy; the shim skips instead (listed in third_party/EXCLUSIONS.md).
package cryptotest

import (
	"crypto/fips140"
	"strconv"
	"strings"
	"testing"
)

// MustMinimumFIPS140ModuleVersion skips the test if the FIPS 140-3 module
// version in use is older than min (e.g. "v1.26.0").
func MustMinimumFIPS140ModuleVersion(tb testing.TB, min string) {
	tb.Helper()
	if fips140.Version() == "latest" {
		return
	}
	if parseFIPS140MinorVersion(tb, fips140.Version()) < parseFIPS140MinorVersion(tb, min) {
		tb.Skipf("test requires FIPS 140-3 module %s or later", min)
	}
}

func parseFIPS140MinorVersion(tb testing.TB, version string) int {
	tb.Helper()
	v, ok := strings.CutPrefix(version, "v1.")
	if !ok {
		tb.Fatalf("unexpected FIPS 140 version format: %q", version)
	}
	v, _, ok = strings.Cut(v, ".")
	if !ok {
		tb.Fatalf("unexpected FIPS 140 version format: %q", version)
	}
	i, err := strconv.Atoi(v)
	if err != nil {
		tb.Fatalf("unexpected FIPS 140 version format %q: %v", version, err)
	}
	return i
}

// RerunWithFIPS140Enforced skips: see the package comment.
func RerunWithFIPS140Enforced(t *testing.T) {
	t.Helper()
	t.Skip("ed3k fork: GODEBUG=fips140=only re-run not applicable (not a FIPS 140-3 module; see third_party/EXCLUSIONS.md)")
}
