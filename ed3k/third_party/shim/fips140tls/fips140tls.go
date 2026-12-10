// Shim for crypto/tls/internal/fips140tls (GOROOT-private), as used by the
// generated copy of crypto/tls. Upstream's Required() is true only when the
// process runs in FIPS 140-3 mode (GODEBUG=fips140=on/only) or the
// Go+BoringCrypto fipsonly package is imported. The ed3k fork does not run
// on the FIPS module boundary (it copies tls12/tls13 out of it), so it never
// claims FIPS mode: Required() starts false, which is upstream's behaviour in
// the default, non-FIPS mode. Force and TestingOnlyAbandon keep upstream's
// semantics so that crypto/tls's own policy tests can exercise the
// FIPS-restricted code paths.
package fips140tls

import "sync/atomic"

var required atomic.Bool

// Force forces crypto/tls to restrict TLS configurations to FIPS-approved settings.
func Force() {
	required.Store(true)
}

// Required reports whether FIPS-approved settings are required.
func Required() bool {
	return required.Load()
}

// TestingOnlyAbandon undoes Force; for tests only.
func TestingOnlyAbandon() {
	required.Store(false)
}
