package identity

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"filippo.io/edwards25519"
)

// Values from ed3k/testdata/vectors-v1-excerpt.md.
const (
	vecPub1   = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	vecSeed1  = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	vecID1    = "cf617f4479e97358c9d31741900a90ae"
	vecObf1   = "cf617f4479e97358c9d31741"
	vecPub2   = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
	vecSeed2  = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
	vecID2    = "017da93e9fc9e3079a462d8b461dfc9b"
	vecNetID  = "19f07e3be153aed603e15b7c7c50ee13"
	vecSalt   = "0102030405060708"
	vecObfK00 = "015bc0e543423a9ede489325944e161ff19848369026217d2944ecd547e08588"
	vecObfK01 = "044d7656afac36bcaf6015a915045f7c3ce8f1da93d2cde4edfcde8285b62fe2"
	vecObfKNt = "cf09d12875ae26aa9753d30b2841f2114549a29eb7e82ea736bc60f223c5009a"
	vecXPub   = "d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e"
	vecXPriv  = "307c83864f2833cb427a2ef1c00a013cfdff2768d980c0a3a520f006904de94f"

	vecBody = "08808cbbd60612460a20453b9482e0d4f14e084be18f10b4b16b0f61bfa2ffae0f6e48fc4a0e9bc3e394" +
		"10101a205468652e4269675f536c65657020283139343629205b31303830705d2e6d6b76"
	vecTarget = "f797b920611f6bebcb89cad846086177"
	vecSig    = "b1c5bcac6211b9e588444546096a6b4a817476d8103a32084162df8641ce5f8b" +
		"7960c6196eec9e53ef5430e4ba978024b30bec48f02861507ce71c8d67b25102"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// vecSigned returns "ed3k v1 record" ‖ kind ‖ target ‖ body of the excerpt's
// signed KEYWORD record.
func vecSigned(t testing.TB) []byte {
	var m []byte
	m = append(m, "ed3k v1 record"...)
	m = append(m, 0x02) // KEYWORD
	m = append(m, unhex(t, vecTarget)...)
	m = append(m, unhex(t, vecBody)...)
	return m
}

func TestNodeIDVectors(t *testing.T) {
	for _, c := range []struct{ name, seed, pub, id string }{
		{"sample key", vecSeed1, vecPub1, vecID1},
		{"second key", vecSeed2, vecPub2, vecID2},
	} {
		pub := unhex(t, c.pub)
		if err := ValidatePublicKey(pub); err != nil {
			t.Errorf("%s: ValidatePublicKey: %v", c.name, err)
		}
		if err := ValidateKeyForX25519(pub); err != nil {
			t.Errorf("%s: ValidateKeyForX25519: %v", c.name, err)
		}
		id := mustNodeID(t, pub)
		if got := hex.EncodeToString(id[:]); got != c.id {
			t.Errorf("%s: NodeID = %s, want %s", c.name, got, c.id)
		}
		k, err := NodeKeyFromSeed(unhex(t, c.seed))
		if err != nil {
			t.Fatalf("%s: NodeKeyFromSeed: %v", c.name, err)
		}
		if !bytes.Equal(k.Public(), pub) {
			t.Errorf("%s: seed gives public key %x, want %s", c.name, k.Public(), c.pub)
		}
		if k.NodeID() != id {
			t.Errorf("%s: NodeKey.NodeID differs from NodeID", c.name)
		}
	}
	id := mustNodeID(t, unhex(t, vecPub1))
	obf := ObfID(id)
	if got := hex.EncodeToString(obf[:]); got != vecObf1 {
		t.Errorf("ObfID = %s, want %s", got, vecObf1)
	}
}

// TestHVectors checks H on the other H-based vectors of the excerpt (§4.3),
// including several data arguments, and the extended-output property of §0.
func TestHVectors(t *testing.T) {
	netFull := H("ed3k v1 net", []byte("ed3k test"))
	if got := hex.EncodeToString(netFull[:16]); got != vecNetID {
		t.Errorf("net_id = %s, want %s", got, vecNetID)
	}
	id := mustNodeID(t, unhex(t, vecPub1))
	obf := ObfID(id)
	salt := unhex(t, vecSalt)
	for _, c := range []struct {
		name string
		data [][]byte
		want string
	}{
		{"public dir 0", [][]byte{obf[:], {0x00}, salt}, vecObfK00},
		{"public dir 1", [][]byte{obf[:], {0x01}, salt}, vecObfK01},
		{"test network dir 0", [][]byte{netFull[:16], obf[:], {0x00}, salt}, vecObfKNt},
	} {
		got := H("ed3k v1 obfs", c.data...)
		if hex.EncodeToString(got[:]) != c.want {
			t.Errorf("%s: key = %x, want %s", c.name, got, c.want)
		}
		joined := H("ed3k v1 obfs", bytes.Join(c.data, nil))
		if joined != got {
			t.Errorf("%s: H of the parts differs from H of their concatenation", c.name)
		}
	}

	h := H(CtxNodeID, unhex(t, vecPub1))
	long := make([]byte, 100)
	HExtended(long, CtxNodeID, unhex(t, vecPub1))
	if !bytes.Equal(long[:32], h[:]) {
		t.Errorf("HExtended's first 32 bytes differ from H")
	}
	if bytes.Equal(long[32:64], h[:]) || bytes.Equal(long[32:64], make([]byte, 32)) {
		t.Errorf("HExtended's bytes 32..64 look wrong: %x", long[32:64])
	}
	if H("") != H("", nil) || H("x") == H("y") {
		t.Errorf("H with no data or different contexts misbehaves")
	}
}

// TestKeyConversionVector checks that the sample key, which passes
// ValidateKeyForX25519, converts to the excerpt's §6.4 values using the
// standard conversion (edwards25519's BytesMontgomery, SHA-512 and clamping).
// It documents what ValidateKeyForX25519 guards; the conversion itself is not
// part of this package.
func TestKeyConversionVector(t *testing.T) {
	pub := unhex(t, vecPub1)
	if err := ValidateKeyForX25519(pub); err != nil {
		t.Fatal(err)
	}
	p, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(p.BytesMontgomery()); got != vecXPub {
		t.Errorf("x_public = %s, want %s", got, vecXPub)
	}
	h := sha512.Sum512(unhex(t, vecSeed1))
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	if got := hex.EncodeToString(h[:32]); got != vecXPriv {
		t.Errorf("x_private = %s, want %s", got, vecXPriv)
	}
}

func TestSignedRecordVector(t *testing.T) {
	signed := vecSigned(t)
	if len(signed) != 109 {
		t.Fatalf("signed is %d bytes, want 109", len(signed))
	}
	pub, sig := unhex(t, vecPub1), unhex(t, vecSig)
	if err := VerifyStrict(pub, signed, sig); err != nil {
		t.Errorf("VerifyStrict of the valid record: %v", err)
	}
	k, err := NodeKeyFromSeed(unhex(t, vecSeed1))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := k.Signer().Sign(nil, signed, crypto.Hash(0)); err != nil || !bytes.Equal(got, sig) {
		t.Errorf("signing with the sample seed gives %x, want %s", got, vecSig)
	}
	// Any change to the signed bytes or the signature fails the equation.
	bad := bytes.Clone(signed)
	bad[14] = 0x03 // kind
	if err := VerifyStrict(pub, bad, sig); !errors.Is(err, ErrEquation) {
		t.Errorf("other kind: got %v, want ErrEquation", err)
	}
	if err := VerifyStrict(unhex(t, vecPub2), signed, sig); !errors.Is(err, ErrEquation) {
		t.Errorf("other key: got %v, want ErrEquation", err)
	}
}

// laxEquationHolds reports whether [S mod L]B = R + [k]A with k =
// SHA-512(R ‖ A ‖ M) mod L, decoding R and A leniently (edwards25519's
// SetBytes) and reducing S: what a verifier skipping every §10.7 check sees.
func laxEquationHolds(t *testing.T, pub, msg, sig []byte) bool {
	t.Helper()
	R, err := new(edwards25519.Point).SetBytes(sig[:32])
	if err != nil {
		t.Fatalf("R does not decode even leniently: %v", err)
	}
	A, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil {
		t.Fatalf("A does not decode even leniently: %v", err)
	}
	wide := make([]byte, 64)
	copy(wide, sig[32:])
	S, err := new(edwards25519.Scalar).SetUniformBytes(wide)
	if err != nil {
		t.Fatal(err)
	}
	h := sha512.New()
	h.Write(sig[:32])
	h.Write(pub)
	h.Write(msg)
	k, err := new(edwards25519.Scalar).SetUniformBytes(h.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	lhs := new(edwards25519.Point).ScalarBaseMult(S)
	rhs := new(edwards25519.Point).Add(R, new(edwards25519.Point).ScalarMult(k, A))
	return lhs.Equal(rhs) == 1
}

// TestRejectedSignatureVectors checks the five rejected forms of the excerpt.
// Each is rejected by VerifyStrict for the stated reason. The test also
// records, as documentation, which of them crypto/ed25519.Verify alone
// accepts: that is why ed3k must never call it directly.
func TestRejectedSignatureVectors(t *testing.T) {
	signed := vecSigned(t)
	for _, c := range []struct {
		name, pub, sig string
		want           error
		goAccepts      bool // observed behaviour of crypto/ed25519.Verify (Go 1.27.5)
	}{
		{
			name: "S not below L",
			pub:  vecPub1,
			sig: "b1c5bcac6211b9e588444546096a6b4a817476d8103a32084162df8641ce5f8b" +
				"6634bc76884fb1abc5f1278799915f39b30bec48f02861507ce71c8d67b25112",
			want: ErrSNotReduced, goAccepts: false,
		},
		{
			name: "R of small order (identity)",
			pub:  vecPub1,
			sig: "0100000000000000000000000000000000000000000000000000000000000000" +
				"a466c59a42f6107cb6af91b61f753b1f0637a80cace2234de45f5254eb8da90d",
			want: ErrSmallOrder, goAccepts: true,
		},
		{
			name: "R not canonical (identity as y = 1 + p)",
			pub:  vecPub1,
			sig: "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" +
				"ef4e5f0ad5f8dcc6e01eceeca12eab1b0621a0be115e2a07239f73b87403a90c",
			want: ErrNonCanonical, goAccepts: false,
		},
		{
			name: "A of small order (order 8)",
			pub:  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
			sig: "f47e49f9d07ad2c1606b4d94067c41f9777d4ffda709b71da1d88628fce34d85" +
				"0600000000000000000000000000000000000000000000000000000000000000",
			want: ErrSmallOrder, goAccepts: true,
		},
		{
			name: "A not canonical (order-4 point as y = p)",
			pub:  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			sig: "2f1132ca61ab38dff00f2fea3228f24c6c71d58085b80e47e19515cb27e8d047" +
				"0400000000000000000000000000000000000000000000000000000000000000",
			want: ErrNonCanonical, goAccepts: true,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			pub, sig := unhex(t, c.pub), unhex(t, c.sig)
			if !laxEquationHolds(t, pub, signed, sig) {
				t.Errorf("vector broken: the equation does not hold with the checks skipped")
			}
			err := VerifyStrict(pub, signed, sig)
			if err == nil {
				t.Fatalf("VerifyStrict accepted it")
			}
			if !errors.Is(err, ErrInvalidSignature) || !errors.Is(err, c.want) {
				t.Errorf("VerifyStrict: %v, want %v", err, c.want)
			}
			got := ed25519.Verify(pub, signed, sig)
			if got != c.goAccepts {
				t.Errorf("crypto/ed25519.Verify = %v, documented as %v", got, c.goAccepts)
			}
			t.Logf("VerifyStrict: %v; crypto/ed25519.Verify alone accepts: %v", err, got)
		})
	}
}

// Mixed-order key vectors. vecMixedPub = A + T8, A the sample key (vecPub1)
// and T8 the excerpt's order-8 point; it is not of small order, so
// ValidatePublicKey accepts it. Both signatures were made with the sample
// seed's scalar a and RFC 8032's deterministic nonce, with k = SHA-512(R ‖
// vecMixedPub ‖ M) mod L and S = r + k·a. The verifier sees R + [k]A' =
// [S]B + [k]T8, so the cofactorless equation holds iff k ≡ 0 (mod 8), while a
// cofactored verifier ([8][S]B = [8]R + [8][k]A') would accept both.
const (
	vecT8         = "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"
	vecMixedPub   = "9158312a9a8d6e3b34c891d6d61444f8b8211c5117ebad15bdb0bd68b07e0245"
	vecMixedMsgOK = "ed3k mixed-order vector 8" // k ≡ 0 (mod 8): accepted
	vecMixedSigOK = "8858563118c4405fa58f9910163e7fc39dbfb3e90e89f394cb982bdd58a413d8" +
		"a849dc6f8a219729c1ef75dd72276b76ff4816713f29d096f87960281a745905"
	vecMixedMsgBad = "ed3k mixed-order vector 0" // k ≡ 2 (mod 8): rejected
	vecMixedSigBad = "d13671ca1990447cbddc68134319cc8a7275b984707f27f8420a9f1e6a743e1e" +
		"6c2b676f9eac163888f963afa6f0903111af5c5533572227dcf67c8c0a43000c"
)

// kMod8 returns SHA-512(R ‖ A ‖ M) mod L, mod 8.
func kMod8(t *testing.T, pub, msg, sig []byte) byte {
	h := sha512.New()
	h.Write(sig[:32])
	h.Write(pub)
	h.Write(msg)
	k, err := new(edwards25519.Scalar).SetUniformBytes(h.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	return k.Bytes()[0] & 7
}

// cofactoredEquationHolds reports whether [8][S]B = [8]R + [8][k]A.
func cofactoredEquationHolds(t *testing.T, pub, msg, sig []byte) bool {
	R, _ := new(edwards25519.Point).SetBytes(sig[:32])
	A, _ := new(edwards25519.Point).SetBytes(pub)
	S, err := new(edwards25519.Scalar).SetCanonicalBytes(sig[32:])
	if R == nil || A == nil || err != nil {
		t.Fatal("vector does not decode")
	}
	h := sha512.New()
	h.Write(sig[:32])
	h.Write(pub)
	h.Write(msg)
	k, _ := new(edwards25519.Scalar).SetUniformBytes(h.Sum(nil))
	lhs := new(edwards25519.Point).ScalarBaseMult(S)
	rhs := new(edwards25519.Point).Add(R, new(edwards25519.Point).ScalarMult(k, A))
	return new(edwards25519.Point).MultByCofactor(lhs).Equal(new(edwards25519.Point).MultByCofactor(rhs)) == 1
}

// TestMixedOrderKeySignatures pins the cofactorless equation of §10.7 with a
// mixed-order public key: one signature (k ≡ 0 mod 8) is accepted, the other
// is rejected with ErrEquation although a cofactored verifier accepts it.
func TestMixedOrderKeySignatures(t *testing.T) {
	A, _ := new(edwards25519.Point).SetBytes(unhex(t, vecPub1))
	T8, _ := new(edwards25519.Point).SetBytes(unhex(t, vecT8))
	if got := hex.EncodeToString(new(edwards25519.Point).Add(A, T8).Bytes()); got != vecMixedPub {
		t.Fatalf("A + T8 = %s, want %s", got, vecMixedPub)
	}
	pub := unhex(t, vecMixedPub)
	if err := ValidatePublicKey(pub); err != nil {
		t.Fatalf("mixed-order key rejected: %v", err)
	}
	for _, c := range []struct {
		msg, sig string
		kMod8    byte
		want     error
	}{
		{vecMixedMsgOK, vecMixedSigOK, 0, nil},
		{vecMixedMsgBad, vecMixedSigBad, 2, ErrEquation},
	} {
		msg, sig := []byte(c.msg), unhex(t, c.sig)
		if m := kMod8(t, pub, msg, sig); m != c.kMod8 {
			t.Fatalf("%q: k mod 8 = %d, want %d", c.msg, m, c.kMod8)
		}
		if !cofactoredEquationHolds(t, pub, msg, sig) {
			t.Fatalf("%q: vector broken, cofactored equation does not hold", c.msg)
		}
		err := VerifyStrict(pub, msg, sig)
		if c.want == nil && err != nil {
			t.Errorf("%q: VerifyStrict = %v, want accepted", c.msg, err)
		}
		if c.want != nil && (!errors.Is(err, c.want) || !errors.Is(err, ErrInvalidSignature)) {
			t.Errorf("%q: VerifyStrict = %v, want %v", c.msg, err, c.want)
		}
		if got := ed25519.Verify(pub, msg, sig); got != (c.want == nil) {
			t.Errorf("%q: crypto/ed25519.Verify = %v", c.msg, got)
		}
	}
}
