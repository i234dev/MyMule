// Shim for crypto/internal/fips140/hkdf (GOROOT-private), as used by the
// generated copy of crypto/internal/fips140/tls13. It implements nothing
// itself: it delegates to the standard library's crypto/hkdf, which is a thin
// wrapper over the very same crypto/internal/fips140/hkdf. The only
// differences are the error results of the public API, returned when
// keyLen > 255*hash size (where the internal function panics with "counter
// overflow") or, in FIPS 140-only mode, for short keys; both are turned back
// into panics here. TLS 1.3 never requests such lengths, so outputs are
// identical to upstream.
package hkdf

import (
	"crypto/hkdf"
	"hash"
)

// Extract returns the HKDF-Extract PRK for secret and salt.
func Extract[H hash.Hash](h func() H, secret, salt []byte) []byte {
	prk, err := hkdf.Extract(h, secret, salt)
	if err != nil {
		panic(err)
	}
	return prk
}

// Expand returns keyLen bytes of HKDF-Expand output.
func Expand[H hash.Hash](h func() H, pseudorandomKey []byte, info string, keyLen int) []byte {
	out, err := hkdf.Expand(h, pseudorandomKey, info, keyLen)
	if err != nil {
		panic(err)
	}
	return out
}
