package identity

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"filippo.io/edwards25519"
)

var (
	// ErrInvalidSignature is wrapped by every error VerifyStrict returns.
	ErrInvalidSignature = errors.New("ed3k identity: invalid signature")
	// ErrSignatureLength: the signature is not 64 bytes.
	ErrSignatureLength = errors.New("ed3k identity: signature is not 64 bytes")
	// ErrSNotReduced: the signature's S is not below the group order L.
	ErrSNotReduced = errors.New("ed3k identity: signature S not below the group order")
	// ErrEquation: all encodings are valid but [S]B = R + [k]A does not hold.
	ErrEquation = errors.New("ed3k identity: signature equation does not hold")
)

// sigError wraps a reason into an error matching both ErrInvalidSignature and
// the reason; part says which input was at fault.
func sigError(part string, reason error) error {
	return fmt.Errorf("%w: %s: %w", ErrInvalidSignature, part, reason)
}

// VerifyStrict verifies an Ed25519 signature (RFC 8032 §5.1.7, pure Ed25519)
// of msg under pub with every choice fixed by §10.7:
//
//  1. sig is exactly 64 bytes;
//  2. S (sig[32:]) is below the group order L;
//  3. R (sig[:32]) is a canonical encoding of a point on the curve that is not
//     of small order;
//  4. pub passes ValidatePublicKey (32 bytes, canonical, on the curve, not of
//     small order);
//  5. the cofactorless equation [S]B = R + [k]A holds, checked by
//     crypto/ed25519.Verify.
//
// It returns nil only if all five hold. Step 5 runs only after steps 1-4 have
// all passed, and there is no other path to a nil result. On failure the error
// wraps ErrInvalidSignature and one of ErrSignatureLength, ErrSNotReduced,
// ErrKeyLength, ErrNonCanonical, ErrNotOnCurve, ErrSmallOrder or ErrEquation.
//
// This is ed25519-dalek's verify_strict plus the check that A's encoding is
// canonical, as §10.7 requires. It is the only signature check ed3k may use,
// including for the TLS CertificateVerify of a raw public key.
func VerifyStrict(pub, msg, sig []byte) error {
	if len(sig) != ed25519.SignatureSize {
		return sigError("signature", ErrSignatureLength)
	}
	if _, err := new(edwards25519.Scalar).SetCanonicalBytes(sig[32:]); err != nil {
		return sigError("S", ErrSNotReduced)
	}
	if _, err := decodeStrict(sig[:32]); err != nil {
		if errors.Is(err, ErrKeyLength) { // unreachable: sig[:32] is 32 bytes
			return sigError("R", ErrSignatureLength)
		}
		return sigError("R", err)
	}
	if _, err := decodeStrict(pub); err != nil {
		return sigError("public key", err)
	}
	// Steps 1-4 passed: pub is exactly 32 bytes (ed25519.Verify would panic
	// otherwise) and every encoding is strict. crypto/ed25519 checks the
	// equation without the cofactor; it re-checks S < L and compares the
	// recomputed R with sig[:32] byte for byte.
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return sigError("equation", ErrEquation)
	}
	return nil
}
