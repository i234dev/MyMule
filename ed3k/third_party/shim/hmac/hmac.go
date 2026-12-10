// Shim for crypto/internal/fips140/hmac (GOROOT-private), as used by the
// generated copy of crypto/internal/fips140/tls12 (the TLS 1.2 PRF). It
// delegates to the standard library's crypto/hmac, which wraps the very same
// internal HMAC; the generic signature of the internal New is kept so the
// copied code compiles unchanged. Output is identical to upstream.
package hmac

import (
	"crypto/hmac"
	"hash"
)

// New returns a new HMAC hash using the given hash constructor and key.
func New[H hash.Hash](h func() H, key []byte) hash.Hash {
	return hmac.New(func() hash.Hash { return h() }, key)
}
