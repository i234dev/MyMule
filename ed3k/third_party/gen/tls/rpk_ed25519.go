// Added by the ed3k fork (not upstream Go); distributed under the same
// license as the rest of this package, found in the LICENSE file.

// ed3k TLS-004: strict Ed25519 for the raw public key profile, the rules of
// ed3k Protocol.md §10.7 (and §4.1 for the peer key). The same checks are
// implemented by mymule/ed3k/identity (ValidatePublicKey, VerifyStrict);
// this fork does not import ed3k packages, so they are repeated here and a
// test in ed3k/identity cross-checks the two. Curve arithmetic comes from
// filippo.io/edwards25519; the final equation from crypto/ed25519.

package tls

import (
	"crypto/ed25519"
	"crypto/subtle"
	"errors"

	"filippo.io/edwards25519"
)

// rpkFieldP is p = 2²⁵⁵ − 19, 32 bytes little-endian.
var rpkFieldP = [32]byte{
	0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
}

// rpkDecodeStrict decodes a point encoding under §10.7: 32 bytes, y < p
// (sign bit ignored), on the curve, re-encoding to the same bytes (which
// rejects x = 0 with the sign bit set), not of small order.
func rpkDecodeStrict(b []byte) error {
	if len(b) != ed25519.PublicKeySize {
		return errors.New("point is not 32 bytes")
	}
	canonical := false
	for i := 31; i >= 0; i-- {
		v := b[i]
		if i == 31 {
			v &= 0x7f
		}
		if v != rpkFieldP[i] {
			canonical = v < rpkFieldP[i]
			break
		}
	}
	if !canonical {
		return errors.New("non-canonical point encoding")
	}
	p, err := new(edwards25519.Point).SetBytes(b)
	if err != nil {
		return errors.New("point not on the curve")
	}
	if subtle.ConstantTimeCompare(p.Bytes(), b) != 1 {
		return errors.New("non-canonical point encoding")
	}
	if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return errors.New("point of small order")
	}
	return nil
}

// rpkCheckPublicKey checks a peer's raw Ed25519 public key strictly.
func rpkCheckPublicKey(pub []byte) error {
	return rpkDecodeStrict(pub)
}

// rpkVerifySignature verifies an Ed25519 signature of msg under pub with
// §10.7's rules: 64 bytes, S < L, R strict, pub strict, then the
// cofactorless equation (crypto/ed25519.Verify).
func rpkVerifySignature(pub, msg, sig []byte) error {
	if len(sig) != ed25519.SignatureSize {
		return errors.New("signature is not 64 bytes")
	}
	if _, err := new(edwards25519.Scalar).SetCanonicalBytes(sig[32:]); err != nil {
		return errors.New("signature S not below the group order")
	}
	if err := rpkDecodeStrict(sig[:32]); err != nil {
		return errors.New("signature R: " + err.Error())
	}
	if err := rpkDecodeStrict(pub); err != nil {
		return errors.New("public key: " + err.Error())
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return errors.New("Ed25519 verification failure")
	}
	return nil
}
