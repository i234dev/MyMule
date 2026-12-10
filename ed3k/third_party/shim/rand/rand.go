// Test-only shim for crypto/internal/rand (GOROOT-private), limited to what
// the generated crypto/tls tests use: SetTestingReader, called only by
// benchmarkHandshakeServer to make the server's randomness deterministic so
// that a recorded handshake can be replayed. The hook it sets lives inside
// the standard library and cannot be reached from outside GOROOT, so this
// shim is a no-op and that benchmark is skipped by a test-exclusion patch
// (third_party/EXCLUSIONS.md). No test (as opposed to benchmark) uses it, and
// nothing outside _test.go files imports this package.
package rand

import "io"

// SetTestingReader is a no-op; see the package comment.
func SetTestingReader(r io.Reader) {}
