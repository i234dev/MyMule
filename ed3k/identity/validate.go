package identity

import (
	"crypto/ed25519"
	"crypto/subtle"
	"errors"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
)

// Reasons a key or signature is rejected. Every error returned by
// ValidatePublicKey, ValidateKeyForX25519 and VerifyStrict wraps exactly one
// of these (and, for a signature, also ErrInvalidSignature).
var (
	// ErrKeyLength: the public key is not 32 bytes.
	ErrKeyLength = errors.New("ed3k identity: public key is not 32 bytes")
	// ErrNonCanonical: the point encoding is not canonical (y ≥ 2²⁵⁵−19, or
	// an encoding that does not re-encode to the same bytes, such as x = 0
	// with the sign bit set).
	ErrNonCanonical = errors.New("ed3k identity: non-canonical point encoding")
	// ErrNotOnCurve: the encoding does not decode to a point of the curve.
	ErrNotOnCurve = errors.New("ed3k identity: point not on the curve")
	// ErrSmallOrder: the point is of small order ([8]P is the identity).
	ErrSmallOrder = errors.New("ed3k identity: point of small order")
	// ErrX25519Unsafe: y = 1 or y = −1, which §6.4 refuses to convert.
	ErrX25519Unsafe = errors.New("ed3k identity: key has y = 1 or y = -1, refused for X25519 conversion")
)

// fieldPLE is the field prime p = 2²⁵⁵ − 19 in 32-byte little-endian form.
var fieldPLE = [32]byte{
	0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
}

// yIsCanonical reports whether the y coordinate of a 32-byte point encoding,
// read little-endian with the sign bit (bit 255) cleared, is below
// p = 2²⁵⁵ − 19 (§6.4, §10.7). Variable time: it only handles public data.
func yIsCanonical(b []byte) bool {
	for i := 31; i >= 0; i-- {
		v := b[i]
		if i == 31 {
			v &= 0x7f // the sign bit of x is not part of y
		}
		if v != fieldPLE[i] {
			return v < fieldPLE[i]
		}
	}
	return false // y == p
}

// decodeStrict decodes a 32-byte Ed25519 point encoding under §10.7's strict
// rules, in this order: length, canonical y, on the curve, the decoded point
// re-encodes to exactly the input bytes, not of small order. It returns the
// point only if every check passed.
func decodeStrict(b []byte) (*edwards25519.Point, error) {
	if len(b) != ed25519.PublicKeySize {
		return nil, ErrKeyLength
	}
	if !yIsCanonical(b) {
		return nil, ErrNonCanonical
	}
	p, err := new(edwards25519.Point).SetBytes(b)
	if err != nil {
		return nil, ErrNotOnCurve
	}
	// edwards25519.SetBytes accepts non-canonical encodings (y ≥ p, already
	// excluded above, and x = 0 with the sign bit set); the canonical
	// encoding is the only one that re-encodes to itself.
	if subtle.ConstantTimeCompare(p.Bytes(), b) != 1 {
		return nil, ErrNonCanonical
	}
	if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return nil, ErrSmallOrder
	}
	return p, nil
}

// ValidatePublicKey applies the strict Ed25519 public-key checks of §4.1 and
// §10.7: exactly 32 bytes, canonical encoding (y < 2²⁵⁵ − 19 read
// little-endian with the sign bit cleared, and the decoded point re-encodes to
// the same bytes), on the curve, and not of small order. It returns nil only
// if all hold; otherwise the error wraps one of ErrKeyLength,
// ErrNonCanonical, ErrNotOnCurve or ErrSmallOrder.
//
// Points of mixed order (a prime-order point plus a non-zero torsion
// component) are not of small order and pass, as in §10.7 and ed25519-dalek's
// verify_strict.
//
// Passing this check does not authenticate anyone: see the package
// documentation.
func ValidatePublicKey(pub []byte) error {
	_, err := decodeStrict(pub)
	return err
}

// ValidateKeyForX25519 applies ValidatePublicKey and §6.4's extra rule for
// converting an Ed25519 public key to X25519: y = 1 and y = −1 are refused
// (error wrapping ErrX25519Unsafe). An ed3k node key MUST pass this check
// before it is converted with x_public = (1 + y) / (1 − y). (Both values are
// also small-order points, so ValidatePublicKey already rejects them; the
// explicit check keeps §6.4's rule independent of that fact.)
//
// The caller converting the key still has to refuse an all-zero X25519 shared
// secret after the key agreement (§6.4).
func ValidateKeyForX25519(pub []byte) error {
	if _, err := decodeStrict(pub); err != nil {
		return err
	}
	if yIsPlusOrMinusOne(pub) {
		return ErrX25519Unsafe
	}
	return nil
}

// yIsPlusOrMinusOne reports whether the y coordinate of a 32-byte point
// encoding (bit 255, the sign of x, ignored) is 1 or −1 modulo p.
func yIsPlusOrMinusOne(b []byte) bool {
	y, err := new(field.Element).SetBytes(b)
	if err != nil {
		return false // not 32 bytes; callers check the length first
	}
	one := new(field.Element).One()
	minusOne := new(field.Element).Negate(one)
	return y.Equal(one) == 1 || y.Equal(minusOne) == 1
}
