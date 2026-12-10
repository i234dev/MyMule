package identity

import (
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"filippo.io/edwards25519"
)

// An independent model of §10.7's strict Ed25519 rules, written from the
// curve's definition with math/big (test code only; slow and variable time).
// The fuzz targets compare the package against it. It shares nothing with the
// package's implementation: no edwards25519 decoding, no crypto/ed25519.
//
// Curve: −x² + y² = 1 + d·x²·y² over GF(p), p = 2²⁵⁵ − 19,
// d = −121665/121666, base point B with y = 4/5 and x even, group order
// L = 2²⁵² + 27742317777372353535851937790883648493.

var (
	orP = func() *big.Int {
		p := new(big.Int).Lsh(big.NewInt(1), 255)
		return p.Sub(p, big.NewInt(19))
	}()
	orD = func() *big.Int {
		d := new(big.Int).ModInverse(big.NewInt(121666), orP)
		d.Mul(d, big.NewInt(-121665))
		return d.Mod(d, orP)
	}()
	orL = func() *big.Int {
		l, _ := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
		return l.Add(l, new(big.Int).Lsh(big.NewInt(1), 252))
	}()
	orB = func() orPoint {
		y := new(big.Int).ModInverse(big.NewInt(5), orP)
		y.Mul(y, big.NewInt(4)).Mod(y, orP)
		x, ok := orRecoverX(y, 0)
		if !ok {
			panic("oracle: base point does not decode")
		}
		return orAffine(x, y)
	}()
)

// orPoint is a point in extended coordinates (X:Y:Z:T), x = X/Z, y = Y/Z,
// x·y = T/Z.
type orPoint struct{ X, Y, Z, T *big.Int }

func orMod(v *big.Int) *big.Int { return v.Mod(v, orP) }

func orMul(a, b *big.Int) *big.Int { return orMod(new(big.Int).Mul(a, b)) }

func orAffine(x, y *big.Int) orPoint {
	return orPoint{new(big.Int).Set(x), new(big.Int).Set(y), big.NewInt(1), orMul(x, y)}
}

func orIdentity() orPoint { return orAffine(big.NewInt(0), big.NewInt(1)) }

// orAdd is the complete addition law for a = −1 twisted Edwards curves in
// extended coordinates (Hisil, Wong, Carter, Dawson 2008, "add-2008-hwcd-3").
func orAdd(p, q orPoint) orPoint {
	a := orMul(orMod(new(big.Int).Sub(p.Y, p.X)), orMod(new(big.Int).Sub(q.Y, q.X)))
	b := orMul(orMod(new(big.Int).Add(p.Y, p.X)), orMod(new(big.Int).Add(q.Y, q.X)))
	c := orMul(orMul(p.T, q.T), orMul(big.NewInt(2), orD))
	d := orMul(orMul(p.Z, q.Z), big.NewInt(2))
	e := orMod(new(big.Int).Sub(b, a))
	f := orMod(new(big.Int).Sub(d, c))
	g := orMod(new(big.Int).Add(d, c))
	h := orMod(new(big.Int).Add(b, a))
	return orPoint{orMul(e, f), orMul(g, h), orMul(f, g), orMul(e, h)}
}

func orScalarMult(k *big.Int, p orPoint) orPoint {
	r := orIdentity()
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = orAdd(r, r)
		if k.Bit(i) == 1 {
			r = orAdd(r, p)
		}
	}
	return r
}

func orEqual(p, q orPoint) bool {
	return orMul(p.X, q.Z).Cmp(orMul(q.X, p.Z)) == 0 && orMul(p.Y, q.Z).Cmp(orMul(q.Y, p.Z)) == 0
}

// orRecoverX solves the curve equation for x given y: x² = (y² − 1)/(d·y² + 1),
// and picks the root whose low bit is sign. ok is false if there is no root.
// It does not apply the x = 0 rule (the caller does).
func orRecoverX(y *big.Int, sign uint) (*big.Int, bool) {
	y2 := orMul(y, y)
	u := orMod(new(big.Int).Sub(y2, big.NewInt(1)))
	v := orMod(new(big.Int).Add(orMul(orD, y2), big.NewInt(1)))
	x2 := orMul(u, new(big.Int).ModInverse(v, orP))
	x := new(big.Int).ModSqrt(x2, orP)
	if x == nil {
		return nil, false
	}
	if x.Bit(0) != sign {
		x.Sub(orP, x)
		orMod(x)
	}
	return x, true
}

// orLE reads b as a little-endian integer.
func orLE(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(be)
}

// Reason classes, shared by the oracle and reasonOf.
const (
	rOK        = "accepted"
	rLength    = "length"
	rNonCanon  = "non-canonical"
	rOffCurve  = "off-curve"
	rSmall     = "small-order"
	rSLength   = "signature-length"
	rSNotRed   = "S-not-reduced"
	rEquation  = "equation"
	rX25519    = "x25519-unsafe"
	rUnknownEr = "unknown-error"
)

// oracleKey applies §10.7's public-key rules to b, in the package's order:
// length, y < p, decodes (x² has a root), x = 0 only with sign bit 0, not of
// small order ([8]P ≠ identity). It returns the point if accepted.
func oracleKey(b []byte) (orPoint, string) {
	if len(b) != 32 {
		return orPoint{}, rLength
	}
	sign := uint(b[31] >> 7)
	yb := append([]byte(nil), b...)
	yb[31] &= 0x7f
	y := orLE(yb)
	if y.Cmp(orP) >= 0 {
		return orPoint{}, rNonCanon
	}
	x, ok := orRecoverX(y, sign)
	if !ok {
		return orPoint{}, rOffCurve
	}
	if x.Sign() == 0 && sign == 1 {
		return orPoint{}, rNonCanon
	}
	p := orAffine(x, y)
	q := orAdd(p, p)
	q = orAdd(q, q)
	q = orAdd(q, q)
	if orEqual(q, orIdentity()) {
		return orPoint{}, rSmall
	}
	return p, rOK
}

// oracleKeyX25519 is oracleKey plus §6.4: y ≠ 1 and y ≠ −1.
func oracleKeyX25519(b []byte) string {
	_, r := oracleKey(b)
	if r != rOK {
		return r
	}
	yb := append([]byte(nil), b...)
	yb[31] &= 0x7f
	y := orLE(yb)
	if y.Cmp(big.NewInt(1)) == 0 || y.Cmp(new(big.Int).Sub(orP, big.NewInt(1))) == 0 {
		return rX25519
	}
	return rOK
}

// oracleVerify applies VerifyStrict's rules in its documented order: sig
// length, S < L, R strict, A strict, then the cofactorless equation
// [S]B = R + [k]A with k = SHA-512(R ‖ A ‖ M) mod L.
func oracleVerify(pub, msg, sig []byte) string {
	if len(sig) != 64 {
		return rSLength
	}
	s := orLE(sig[32:])
	if s.Cmp(orL) >= 0 {
		return rSNotRed
	}
	R, r := oracleKey(sig[:32])
	if r != rOK {
		return r
	}
	A, r := oracleKey(pub)
	if r != rOK {
		return r
	}
	h := sha512.New()
	h.Write(sig[:32])
	h.Write(pub)
	h.Write(msg)
	k := orLE(h.Sum(nil))
	k.Mod(k, orL)
	if !orEqual(orScalarMult(s, orB), orAdd(R, orScalarMult(k, A))) {
		return rEquation
	}
	return rOK
}

// reasonOf maps an error of this package to a reason class.
func reasonOf(err error) string {
	switch {
	case err == nil:
		return rOK
	case errors.Is(err, ErrSignatureLength):
		return rSLength
	case errors.Is(err, ErrSNotReduced):
		return rSNotRed
	case errors.Is(err, ErrKeyLength):
		return rLength
	case errors.Is(err, ErrNonCanonical):
		return rNonCanon
	case errors.Is(err, ErrNotOnCurve):
		return rOffCurve
	case errors.Is(err, ErrSmallOrder):
		return rSmall
	case errors.Is(err, ErrEquation):
		return rEquation
	case errors.Is(err, ErrX25519Unsafe):
		return rX25519
	}
	return rUnknownEr
}

// mutSign signs msg with the key derived from seed as RFC 8032 does, except
// that the public key in the hash and returned is A + [torsA]T8 and the
// nonce point is R + [torsR]T8 (T8 of order 8). With torsA = torsR = 0 it is
// plain Ed25519 (crypto/ed25519.Sign). It also returns k = SHA-512(R ‖ A ‖ M)
// mod L. Test-side signing with edwards25519; not part of the oracle.
func mutSign(t testing.TB, seed, msg []byte, torsA, torsR int) (pub, sig []byte, k *edwards25519.Scalar) {
	t.Helper()
	T8, err := new(edwards25519.Point).SetBytes(unhex(t, vecT8))
	if err != nil {
		t.Fatal(err)
	}
	torsion := func(i int) *edwards25519.Point {
		p := edwards25519.NewIdentityPoint()
		for range i % 8 {
			p.Add(p, T8)
		}
		return p
	}
	h := sha512.Sum512(seed)
	a, err := new(edwards25519.Scalar).SetBytesWithClamping(h[:32])
	if err != nil {
		t.Fatal(err)
	}
	A := new(edwards25519.Point).ScalarBaseMult(a)
	A.Add(A, torsion(torsA))
	pub = A.Bytes()
	rh := sha512.New()
	rh.Write(h[32:])
	rh.Write(msg)
	r, err := new(edwards25519.Scalar).SetUniformBytes(rh.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	R := new(edwards25519.Point).ScalarBaseMult(r)
	R.Add(R, torsion(torsR))
	kh := sha512.New()
	kh.Write(R.Bytes())
	kh.Write(pub)
	kh.Write(msg)
	k, err = new(edwards25519.Scalar).SetUniformBytes(kh.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	S := new(edwards25519.Scalar).MultiplyAdd(k, a, r)
	return pub, append(R.Bytes(), S.Bytes()...), k
}

// TestOracleSelfCheck checks the oracle against known facts, so that a bug
// in it cannot silently weaken the fuzz targets: the base point encoding, the
// excerpt's accepted and rejected forms, every small-order point, and that
// honest signatures satisfy its equation.
func TestOracleSelfCheck(t *testing.T) {
	bEnc := "5866666666666666666666666666666666666666666666666666666666666666"
	if _, r := oracleKey(unhex(t, bEnc)); r != rOK {
		t.Errorf("base point: %s", r)
	}
	if !orEqual(orScalarMult(orL, orB), orIdentity()) {
		t.Errorf("[L]B is not the identity")
	}
	for _, c := range []struct{ enc, want string }{
		{vecPub1, rOK},
		{vecPub2, rOK},
		{vecT8, rSmall},
		{"0100000000000000000000000000000000000000000000000000000000000000", rSmall},
		{"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", rSmall},
		{"0100000000000000000000000000000000000000000000000000000000000080", rNonCanon},
		{"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", rNonCanon},
		{"0200000000000000000000000000000000000000000000000000000000000000", rOffCurve},
	} {
		if _, r := oracleKey(unhex(t, c.enc)); r != c.want {
			t.Errorf("%s: oracle %s, want %s", c.enc, r, c.want)
		}
	}
	for i, p := range torsionPoints(t) {
		if _, r := oracleKey(p.Bytes()); r != rSmall {
			t.Errorf("[%d]T: oracle %s, want %s", i, r, rSmall)
		}
	}
	if r := oracleVerify(unhex(t, vecPub1), vecSigned(t), unhex(t, vecSig)); r != rOK {
		t.Errorf("excerpt signature: oracle %s", r)
	}
	pub, sig, _ := mutSign(t, unhex(t, vecSeed1), vecSigned(t), 0, 0)
	if hexs(pub) != vecPub1 || hexs(sig) != vecSig {
		t.Errorf("mutSign without torsion is not Ed25519: %x %x", pub, sig)
	}
	bad := append([]byte(nil), vecSigned(t)...)
	bad[0] ^= 1
	if r := oracleVerify(unhex(t, vecPub1), bad, unhex(t, vecSig)); r != rEquation {
		t.Errorf("changed message: oracle %s, want %s", r, rEquation)
	}
	// The mixed-order vectors are what mutSign makes with torsion 1 on A, and
	// the oracle agrees with their documented outcome.
	for _, c := range []struct{ msg, sig, want string }{
		{vecMixedMsgOK, vecMixedSigOK, rOK},
		{vecMixedMsgBad, vecMixedSigBad, rEquation},
	} {
		pub, sig, _ := mutSign(t, unhex(t, vecSeed1), []byte(c.msg), 1, 0)
		if hexs(pub) != vecMixedPub || hexs(sig) != c.sig {
			t.Errorf("%q: mutSign gives %x %x", c.msg, pub, sig)
		}
		if r := oracleVerify(pub, []byte(c.msg), sig); r != c.want {
			t.Errorf("%q: oracle %s, want %s", c.msg, r, c.want)
		}
	}
}

// TestValidateMatchesOracle runs the oracle comparison of
// FuzzValidatePublicKey on a fixed, structured input set with every regular
// test run: y near 0, near p and above p with both sign bits, the small-order
// points with both sign bits, mixed-order points, and pseudo-random bytes.
func TestValidateMatchesOracle(t *testing.T) {
	le := func(v *big.Int, sign bool) []byte {
		b := v.FillBytes(make([]byte, 32))
		for i, j := 0, 31; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		if sign {
			b[31] |= 0x80
		}
		return b
	}
	var inputs [][]byte
	for i := int64(0); i <= 40; i++ {
		for _, s := range []bool{false, true} {
			inputs = append(inputs, le(big.NewInt(i), s))
			inputs = append(inputs, le(new(big.Int).Sub(orP, big.NewInt(i+1)), s))
			if i <= 18 {
				inputs = append(inputs, le(new(big.Int).Add(orP, big.NewInt(i)), s))
			}
		}
	}
	A, _ := new(edwards25519.Point).SetBytes(unhex(t, vecPub1))
	for _, tp := range torsionPoints(t) {
		e := tp.Bytes()
		inputs = append(inputs, e, append(e[:31:31], e[31]^0x80))
		inputs = append(inputs, new(edwards25519.Point).Add(A, tp).Bytes())
	}
	for i := range 3000 {
		h := H("ed3k identity oracle test", []byte{byte(i), byte(i >> 8)})
		inputs = append(inputs, h[:])
	}
	counts := map[string]int{}
	for _, in := range inputs {
		_, want := oracleKey(in)
		counts[want]++
		if got := reasonOf(ValidatePublicKey(in)); got != want {
			t.Errorf("ValidatePublicKey(%x): %s, oracle: %s", in, got, want)
		}
		if got, wantX := reasonOf(ValidateKeyForX25519(in)), oracleKeyX25519(in); got != wantX {
			t.Errorf("ValidateKeyForX25519(%x): %s, oracle: %s", in, got, wantX)
		}
	}
	for _, r := range []string{rOK, rNonCanon, rOffCurve, rSmall} {
		if counts[r] == 0 {
			t.Errorf("no input of class %s", r)
		}
	}
	t.Logf("%d inputs: %v", len(inputs), counts)
}

func hexs(b []byte) string { return hex.EncodeToString(b) }
