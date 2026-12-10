// Added by the ed3k fork (not upstream Go); distributed under the same
// license as the rest of this package, found in the LICENSE file.

// ed3k TLS-003: Ed25519 checks of the raw public key profile. This version
// only checks lengths and uses crypto/ed25519; TLS-004 replaces both
// functions with the strict rules of ed3k Protocol.md §10.7.

package tls

import (
	"crypto/ed25519"
	"errors"
)

// rpkCheckPublicKey checks a peer's raw Ed25519 public key.
func rpkCheckPublicKey(pub []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("public key is not 32 bytes")
	}
	return nil
}

// rpkVerifySignature checks an Ed25519 signature of msg under pub.
func rpkVerifySignature(pub, msg, sig []byte) error {
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return errors.New("Ed25519 verification failure")
	}
	return nil
}
