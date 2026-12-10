// Added by the ed3k fork (not upstream Go); distributed under the same
// license as the rest of this package, found in the LICENSE file.

// ed3k TLS-006: ordinary exports of the internals that upstream quic-go
// reaches with go:linkname to crypto/tls (internal/qtls/cipher_suite.go and
// internal/handshake/cipher_suite_fips140.go). In this fork the symbols live
// in mymule/ed3k/third_party/gen/tls, not crypto/tls, so the ed3k quic-go
// copy calls these functions instead (patch QUIC-001).

package tls

import "crypto/cipher"

// QUICCipherSuitesTLS13 returns a pointer to the package's TLS 1.3 cipher
// suite table (upstream cipherSuitesTLS13). quic-go's tests restrict the
// table by assigning a sub-slice through the pointer and restore the saved
// value afterwards; this is not safe for concurrent use with handshakes.
func QUICCipherSuitesTLS13() *[]*cipherSuiteTLS13 { return &cipherSuitesTLS13 }

// QUICDefaultCipherSuitesTLS13 returns a pointer to the default TLS 1.3
// cipher suite preference list (upstream defaultCipherSuitesTLS13), with the
// same mutate-and-restore usage as QUICCipherSuitesTLS13.
func QUICDefaultCipherSuitesTLS13() *[]uint16 { return &defaultCipherSuitesTLS13 }

// QUICDefaultCipherSuitesTLS13NoAES returns a pointer to the default TLS 1.3
// cipher suite preference list used without AES hardware support (upstream
// defaultCipherSuitesTLS13NoAES), with the same usage as above.
func QUICDefaultCipherSuitesTLS13NoAES() *[]uint16 { return &defaultCipherSuitesTLS13NoAES }

// QUICAEADAESGCMTLS13 returns the TLS 1.3 AES-GCM AEAD for key and the
// 12-byte nonce mask (upstream aeadAESGCMTLS13): Seal and Open take the
// 8-byte record sequence number as nonce and XOR it into the mask.
func QUICAEADAESGCMTLS13(key, nonceMask []byte) cipher.AEAD { return aeadAESGCMTLS13(key, nonceMask) }
