// Added by the ed3k fork (not upstream Go); distributed under the same
// license as the rest of this package, found in the LICENSE file.

// ed3k TLS-007: ordinary export, for quic-go's tests only, of the method that
// quic-go's internal/handshake/hkdf_test.go reaches with go:linkname to
// crypto/tls.(*cipherSuiteTLS13).nextTrafficSecret (patch QUIC-090).

package tls

// QUICNextTrafficSecret returns the next TLS 1.3 traffic secret (RFC 8446,
// Section 7.2) for the TLS 1.3 cipher suite id, as computed by this package
// (upstream (*cipherSuiteTLS13).nextTrafficSecret). It returns nil if id is
// not a TLS 1.3 cipher suite. quic-go's TestHKDF compares its own
// hkdfExpandLabel against it.
func QUICNextTrafficSecret(id uint16, trafficSecret []byte) []byte {
	cs := cipherSuiteTLS13ByID(id)
	if cs == nil {
		return nil
	}
	return cs.nextTrafficSecret(trafficSecret)
}
