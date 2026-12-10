// Shim for crypto/internal/boring (GOROOT-private), as used by the generated
// copy of crypto/tls. It replaces the package exactly as Go builds it without
// GOEXPERIMENT=boringcrypto (notboring.go): BoringCrypto is never available,
// so Enabled is false, Unreachable is a no-op and the constructors are never
// reached (they panic like upstream's stubs do). The ed3k fork is never built
// with BoringCrypto, so behaviour is identical to upstream's default build.
package boring

import "crypto/cipher"

// Enabled reports whether BoringCrypto handles supported crypto operations.
const Enabled = false

// Unreachable marks code that should be unreachable when BoringCrypto is in use.
func Unreachable() {}

// NewGCMTLS is only called when Enabled is true.
func NewGCMTLS(cipher.Block) (cipher.AEAD, error) { panic("boringcrypto: not available") }

// NewGCMTLS13 is only called when Enabled is true.
func NewGCMTLS13(cipher.Block) (cipher.AEAD, error) { panic("boringcrypto: not available") }
