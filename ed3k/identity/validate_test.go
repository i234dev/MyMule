package identity

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"

	"filippo.io/edwards25519"
)

var identityEnc = edwards25519.NewIdentityPoint().Bytes()

func isIdentity(p *edwards25519.Point) bool {
	return p.Equal(edwards25519.NewIdentityPoint()) == 1
}

// someCurvePoints returns n points obtained by decoding hash outputs as point
// encodings (most of them have a non-zero torsion component).
func someCurvePoints(t testing.TB, n int) []*edwards25519.Point {
	var out []*edwards25519.Point
	for i := uint64(0); len(out) < n; i++ {
		var ctr [8]byte
		binary.BigEndian.PutUint64(ctr[:], i)
		h := H("ed3k identity test point", ctr[:])
		if p, err := new(edwards25519.Point).SetBytes(h[:]); err == nil {
			out = append(out, p)
		}
		if i > 10000 {
			t.Fatal("no curve points found")
		}
	}
	return out
}

// torsionPoints derives the 8 points of small order with the library: for a
// point P, [L]P = [L−1]P + P is P's torsion component; one of order 8
// generates the whole torsion subgroup. Returns [i]T for i = 0..7.
func torsionPoints(t testing.TB) []*edwards25519.Point {
	one, err := new(edwards25519.Scalar).SetCanonicalBytes(append([]byte{1}, make([]byte, 31)...))
	if err != nil {
		t.Fatal(err)
	}
	lMinusOne := new(edwards25519.Scalar).Negate(one)
	for _, p := range someCurvePoints(t, 64) {
		tp := new(edwards25519.Point).ScalarMult(lMinusOne, p)
		tp.Add(tp, p) // [L]P
		// order of tp: smallest 2^j with [2^j]tp = identity
		q := new(edwards25519.Point).Set(tp)
		order := 1
		for !isIdentity(q) && order <= 8 {
			q.Add(q, q)
			order *= 2
		}
		if order != 8 {
			continue
		}
		pts := []*edwards25519.Point{edwards25519.NewIdentityPoint()}
		for i := 1; i < 8; i++ {
			pts = append(pts, new(edwards25519.Point).Add(pts[i-1], tp))
		}
		return pts
	}
	t.Fatal("no point with an order-8 torsion component found")
	return nil
}

func TestSmallOrderPointsRejected(t *testing.T) {
	pts := torsionPoints(t)
	seen := map[string]bool{}
	for i, p := range pts {
		enc := p.Bytes()
		seen[hex.EncodeToString(enc)] = true
		if !isIdentity(new(edwards25519.Point).MultByCofactor(p)) {
			t.Fatalf("[%d]T: [8]P is not the identity", i)
		}
		if err := ValidatePublicKey(enc); !errors.Is(err, ErrSmallOrder) {
			t.Errorf("[%d]T = %x: ValidatePublicKey = %v, want ErrSmallOrder", i, enc, err)
		}
		if err := ValidateKeyForX25519(enc); err == nil {
			t.Errorf("[%d]T = %x: ValidateKeyForX25519 accepted it", i, enc)
		}
		t.Logf("small-order point [%d]T = %x", i, enc)
	}
	if len(seen) != 8 {
		t.Fatalf("derived %d distinct small-order points, want 8", len(seen))
	}
	// Cross-checks: the identity, y = −1 (order 2) and the excerpt's order-8
	// point are among them.
	for _, want := range []string{
		hex.EncodeToString(identityEnc),
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	} {
		if !seen[want] {
			t.Errorf("%s is not among the derived small-order points", want)
		}
	}
}

// pPlus returns the 32-byte little-endian encoding of p + k, p = 2²⁵⁵ − 19,
// for 0 ≤ k ≤ 18, with the sign bit set if sign.
func pPlus(k byte, sign bool) []byte {
	b := bytes.Clone(fieldPLE[:])
	b[0] += k // 0xed + 18 = 0xff, no carry
	if sign {
		b[31] |= 0x80
	}
	return b
}

func TestNonCanonicalEncodingsRejected(t *testing.T) {
	decodable, notSmall := 0, 0
	for k := byte(0); k <= 18; k++ {
		for _, sign := range []bool{false, true} {
			enc := pPlus(k, sign)
			if yIsCanonical(enc) {
				t.Fatalf("y = p + %d judged canonical", k)
			}
			err := ValidatePublicKey(enc)
			if !errors.Is(err, ErrNonCanonical) {
				t.Errorf("y = p + %d, sign %v (%x): got %v, want ErrNonCanonical", k, sign, enc, err)
			}
			// Document what a lenient decoder makes of it.
			if p, derr := new(edwards25519.Point).SetBytes(enc); derr == nil {
				decodable++
				if !isIdentity(new(edwards25519.Point).MultByCofactor(p)) {
					notSmall++
					t.Logf("y = p + %d, sign %v: decodes leniently to a point NOT of small order (%x)", k, sign, p.Bytes())
				}
			}
		}
	}
	t.Logf("non-canonical y ≥ p encodings: 38, decodable by a lenient decoder: %d, of them not of small order: %d", decodable, notSmall)

	// x = 0 with the sign bit set: y = 1 and y = −1 written with sign 1.
	for _, s := range []string{
		"0100000000000000000000000000000000000000000000000000000000000080",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	} {
		enc := unhex(t, s)
		if !yIsCanonical(enc) {
			t.Fatalf("%s: y should be canonical", s)
		}
		if _, derr := new(edwards25519.Point).SetBytes(enc); derr != nil {
			t.Fatalf("%s: lenient decoder should accept it: %v", s, derr)
		}
		if err := ValidatePublicKey(enc); !errors.Is(err, ErrNonCanonical) {
			t.Errorf("%s: got %v, want ErrNonCanonical", s, err)
		}
	}

	// Boundary: p − 1 is canonical.
	pm1 := bytes.Clone(fieldPLE[:])
	pm1[0]--
	if !yIsCanonical(pm1) {
		t.Errorf("y = p − 1 judged non-canonical")
	}
	pm1[31] |= 0x80
	if !yIsCanonical(pm1) {
		t.Errorf("y = p − 1 with sign bit judged non-canonical")
	}
}

func TestOffCurveRejected(t *testing.T) {
	found := 0
	for y := uint16(2); y < 200 && found < 10; y++ {
		var enc [32]byte
		binary.LittleEndian.PutUint16(enc[:], y)
		if _, err := new(edwards25519.Point).SetBytes(enc[:]); err == nil {
			continue
		}
		found++
		if err := ValidatePublicKey(enc[:]); !errors.Is(err, ErrNotOnCurve) {
			t.Errorf("y = %d: got %v, want ErrNotOnCurve", y, err)
		}
	}
	if found == 0 {
		t.Fatal("no off-curve y found")
	}
}

func TestKeyLengthRejected(t *testing.T) {
	for _, n := range []int{0, 1, 31, 33, 64} {
		if err := ValidatePublicKey(make([]byte, n)); !errors.Is(err, ErrKeyLength) {
			t.Errorf("len %d: got %v, want ErrKeyLength", n, err)
		}
		if err := ValidateKeyForX25519(make([]byte, n)); !errors.Is(err, ErrKeyLength) {
			t.Errorf("ValidateKeyForX25519 len %d: got %v, want ErrKeyLength", n, err)
		}
		if err := VerifyStrict(make([]byte, n), []byte("m"), unhex(t, vecSig)); !errors.Is(err, ErrKeyLength) {
			t.Errorf("VerifyStrict key len %d: got %v, want ErrKeyLength", n, err)
		}
	}
}

func TestYPlusMinusOne(t *testing.T) {
	// y = 1 and y = −1, with either sign bit, are what §6.4 refuses. They are
	// small-order points, so ValidatePublicKey rejects them first; the
	// explicit rule is checked here directly.
	for _, s := range []string{
		"0100000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000080",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	} {
		enc := unhex(t, s)
		if !yIsPlusOrMinusOne(enc) {
			t.Errorf("%s: y not recognised as ±1", s)
		}
		if err := ValidateKeyForX25519(enc); err == nil {
			t.Errorf("%s: ValidateKeyForX25519 accepted it", s)
		}
	}
	for _, s := range []string{vecPub1, vecPub2,
		"0200000000000000000000000000000000000000000000000000000000000000",
		"ebffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	} {
		if yIsPlusOrMinusOne(unhex(t, s)) {
			t.Errorf("%s: wrongly recognised as y = ±1", s)
		}
	}
}

// TestMixedOrderKeyAccepted documents that a key with a torsion component but
// not of small order passes, as §10.7 (and dalek's verify_strict) define it.
func TestMixedOrderKeyAccepted(t *testing.T) {
	A, _ := new(edwards25519.Point).SetBytes(unhex(t, vecPub1))
	T := torsionPoints(t)[1]
	mixed := new(edwards25519.Point).Add(A, T).Bytes()
	if err := ValidatePublicKey(mixed); err != nil {
		t.Errorf("mixed-order key %x rejected: %v", mixed, err)
	}
}

func TestVerifyStrictMisc(t *testing.T) {
	pub, sig, msg := unhex(t, vecPub1), unhex(t, vecSig), vecSigned(t)
	for _, n := range []int{0, 63, 65} {
		s := make([]byte, n)
		copy(s, sig)
		if err := VerifyStrict(pub, msg, s); !errors.Is(err, ErrSignatureLength) {
			t.Errorf("sig len %d: got %v, want ErrSignatureLength", n, err)
		}
	}
	// R off the curve.
	bad := bytes.Clone(sig)
	for y := uint16(2); ; y++ {
		var enc [32]byte
		binary.LittleEndian.PutUint16(enc[:], y)
		if _, err := new(edwards25519.Point).SetBytes(enc[:]); err != nil {
			copy(bad, enc[:])
			break
		}
	}
	if err := VerifyStrict(pub, msg, bad); !errors.Is(err, ErrNotOnCurve) {
		t.Errorf("R off curve: got %v, want ErrNotOnCurve", err)
	}
	// S with high bits set is not below L either.
	bad = bytes.Clone(sig)
	bad[63] |= 0xe0
	if err := VerifyStrict(pub, msg, bad); !errors.Is(err, ErrSNotReduced) {
		t.Errorf("S high bits: got %v, want ErrSNotReduced", err)
	}
	// S check comes before the key check: a bad S with a bad key reports S.
	if err := VerifyStrict(make([]byte, 5), msg, bad); !errors.Is(err, ErrSNotReduced) {
		t.Errorf("bad S and bad key: got %v, want ErrSNotReduced", err)
	}
}

// TestHonestSignaturesVerify: signatures made by crypto/ed25519 with freshly
// generated node keys always pass VerifyStrict.
func TestHonestSignaturesVerify(t *testing.T) {
	for i := 0; i < 200; i++ {
		k, err := GenerateNodeKey()
		if err != nil {
			t.Fatal(err)
		}
		msg := []byte{byte(i), byte(i >> 8), 'm'}
		sig, err := k.Signer().Sign(nil, msg, crypto.Hash(0))
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyStrict(k.Public(), msg, sig); err != nil {
			t.Fatalf("key %v: honest signature rejected: %v", k, err)
		}
	}
}
