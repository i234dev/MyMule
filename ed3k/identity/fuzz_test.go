package identity

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"

	"filippo.io/edwards25519"
)

func addKeySeeds(f *testing.F, add func(pub []byte)) {
	for _, s := range []string{
		vecPub1, vecPub2,
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000080",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0200000000000000000000000000000000000000000000000000000000000000",
	} {
		add(unhex(f, s))
	}
	add(nil)
	add(make([]byte, 31))
}

// FuzzValidatePublicKey: never panics; anything accepted is 32 bytes, has a
// canonical y, decodes, re-encodes to the same bytes and is not of small
// order; ValidateKeyForX25519 accepts only what ValidatePublicKey accepts and
// never y = ±1.
func FuzzValidatePublicKey(f *testing.F) {
	addKeySeeds(f, func(pub []byte) { f.Add(pub) })
	f.Fuzz(func(t *testing.T, pub []byte) {
		err := ValidatePublicKey(pub)
		xerr := ValidateKeyForX25519(pub)
		if err != nil && xerr == nil {
			t.Fatalf("ValidateKeyForX25519 accepted %x, which ValidatePublicKey rejects: %v", pub, err)
		}
		if xerr == nil && yIsPlusOrMinusOne(pub) {
			t.Fatalf("ValidateKeyForX25519 accepted y = ±1: %x", pub)
		}
		if err != nil {
			return
		}
		if len(pub) != 32 || !yIsCanonical(pub) {
			t.Fatalf("accepted %x: wrong length or non-canonical y", pub)
		}
		p, derr := new(edwards25519.Point).SetBytes(pub)
		if derr != nil {
			t.Fatalf("accepted %x, which does not decode: %v", pub, derr)
		}
		if !bytes.Equal(p.Bytes(), pub) {
			t.Fatalf("accepted %x, which re-encodes as %x", pub, p.Bytes())
		}
		if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
			t.Fatalf("accepted small-order %x", pub)
		}
	})
}

// strictOnlyReasons are the rejections by which VerifyStrict may legitimately
// differ from crypto/ed25519.Verify (which accepts these forms).
var strictOnlyReasons = []error{ErrSmallOrder, ErrNonCanonical}

// FuzzVerifyStrict: never panics; anything VerifyStrict accepts,
// crypto/ed25519.Verify accepts too; when crypto/ed25519.Verify accepts and
// VerifyStrict rejects, the reason is one of the stricter §10.7 rules (small
// order, non-canonical), never the equation, S or a length.
func FuzzVerifyStrict(f *testing.F) {
	signed := vecSigned(f)
	f.Add(unhex(f, vecPub1), signed, unhex(f, vecSig))
	for _, c := range [][2]string{
		{vecPub1, "b1c5bcac6211b9e588444546096a6b4a817476d8103a32084162df8641ce5f8b6634bc76884fb1abc5f1278799915f39b30bec48f02861507ce71c8d67b25112"},
		{vecPub1, "0100000000000000000000000000000000000000000000000000000000000000a466c59a42f6107cb6af91b61f753b1f0637a80cace2234de45f5254eb8da90d"},
		{vecPub1, "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7fef4e5f0ad5f8dcc6e01eceeca12eab1b0621a0be115e2a07239f73b87403a90c"},
		{"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", "f47e49f9d07ad2c1606b4d94067c41f9777d4ffda709b71da1d88628fce34d850600000000000000000000000000000000000000000000000000000000000000"},
		{"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "2f1132ca61ab38dff00f2fea3228f24c6c71d58085b80e47e19515cb27e8d0470400000000000000000000000000000000000000000000000000000000000000"},
	} {
		f.Add(unhex(f, c[0]), signed, unhex(f, c[1]))
	}
	// Mixed-order key: accepted (k ≡ 0 mod 8) and rejected (ErrEquation).
	f.Add(unhex(f, vecMixedPub), []byte(vecMixedMsgOK), unhex(f, vecMixedSigOK))
	f.Add(unhex(f, vecMixedPub), []byte(vecMixedMsgBad), unhex(f, vecMixedSigBad))
	f.Add([]byte{}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, pub, msg, sig []byte) {
		err := VerifyStrict(pub, msg, sig)
		if err != nil && !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("error does not wrap ErrInvalidSignature: %v", err)
		}
		if len(pub) != ed25519.PublicKeySize {
			if err == nil {
				t.Fatalf("accepted a %d-byte key", len(pub))
			}
			return // crypto/ed25519.Verify would panic
		}
		goOK := ed25519.Verify(pub, msg, sig)
		if err == nil && !goOK {
			t.Fatalf("VerifyStrict accepted what crypto/ed25519.Verify rejects: pub %x sig %x", pub, sig)
		}
		if err == nil && (ValidatePublicKey(pub) != nil || ValidatePublicKey(sig[:32]) != nil) {
			t.Fatalf("VerifyStrict accepted a non-strict A or R: pub %x sig %x", pub, sig)
		}
		if err != nil && goOK {
			ok := false
			for _, r := range strictOnlyReasons {
				ok = ok || errors.Is(err, r)
			}
			if !ok {
				t.Fatalf("crypto/ed25519.Verify accepts but VerifyStrict says %v: pub %x sig %x", err, pub, sig)
			}
		}
	})
}
