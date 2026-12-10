package identity

import (
	"crypto/ed25519"
	"crypto/sha512"
	"errors"
	"testing"
)

// The fuzz targets compare the package with the independent math/big oracle
// of oracle_test.go: same acceptance, same reason class.

func addKeySeeds(f *testing.F, add func(pub []byte)) {
	for _, s := range []string{
		vecPub1, vecPub2, vecMixedPub, vecT8,
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000080",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0000000000000000000000000000000000000000000000000000000000000080",
		"0200000000000000000000000000000000000000000000000000000000000000",
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	} {
		add(unhex(f, s))
	}
	add(nil)
	add(make([]byte, 31))
	add(make([]byte, 33))
}

// FuzzValidatePublicKey: ValidatePublicKey accepts exactly what the oracle
// accepts, and rejects with the oracle's reason class; the same for
// ValidateKeyForX25519 against the oracle plus §6.4's y ≠ ±1.
func FuzzValidatePublicKey(f *testing.F) {
	addKeySeeds(f, func(pub []byte) { f.Add(pub) })
	f.Fuzz(func(t *testing.T, pub []byte) {
		_, want := oracleKey(pub)
		if got := reasonOf(ValidatePublicKey(pub)); got != want {
			t.Fatalf("ValidatePublicKey(%x): %s, oracle: %s", pub, got, want)
		}
		wantX := oracleKeyX25519(pub)
		if got := reasonOf(ValidateKeyForX25519(pub)); got != wantX {
			t.Fatalf("ValidateKeyForX25519(%x): %s, oracle: %s", pub, got, wantX)
		}
	})
}

// Mutation bits of FuzzVerifyStrict's ops argument.
const (
	opTorsA    = 0x0007 // bits 0-2: add [i]T8 to A before signing (A in the hash)
	opTorsR    = 0x0038 // bits 3-5: add [j]T8 to R before signing (R in the hash)
	opSPlusL   = 0x0040 // replace S with S + L
	opFlipASgn = 0x0080 // flip the sign bit of A after signing
	opFlipRSgn = 0x0100 // flip the sign bit of R after signing
	opFlipMsg  = 0x0200 // flip message bit number (ops >> 10) mod 8·len(msg)
)

// fuzzSeed turns fuzz bytes into a 32-byte Ed25519 seed.
func fuzzSeed(b []byte) []byte {
	if len(b) == ed25519.SeedSize {
		return b
	}
	h := sha512.Sum512(b)
	return h[:ed25519.SeedSize]
}

// FuzzVerifyStrict signs msg with a key derived from seed, applies the
// mutations selected by ops (torsion added to A or R, S + L, sign bits of A
// or R flipped, a message bit flipped), and checks that VerifyStrict's result
// (accepted, or the reason class) is exactly the oracle's. With only torsion
// on A, the oracle itself is checked against the algebra: the cofactorless
// equation holds iff [k·i]T8 is the identity, i.e. k·i ≡ 0 (mod 8).
func FuzzVerifyStrict(f *testing.F) {
	seed1 := unhex(f, vecSeed1)
	f.Add(seed1, vecSigned(f), uint16(0))
	f.Add(seed1, []byte(vecMixedMsgOK), uint16(1))  // = vecMixedSigOK, accepted
	f.Add(seed1, []byte(vecMixedMsgBad), uint16(1)) // = vecMixedSigBad, ErrEquation
	for _, ops := range []uint16{2, 4, 1 << 3, 4 << 3, opSPlusL, opFlipASgn, opFlipRSgn, opFlipMsg | 5<<10,
		1 | opFlipASgn, 3 | 2<<3 | opSPlusL} {
		f.Add([]byte("seed"), []byte("message"), ops)
	}
	f.Add([]byte{}, []byte{}, uint16(0xffff))
	f.Fuzz(func(t *testing.T, seed, msg []byte, ops uint16) {
		torsA, torsR := int(ops&opTorsA), int(ops&opTorsR)>>3
		pub, sig, k := mutSign(t, fuzzSeed(seed), msg, torsA, torsR)
		if ops&opSPlusL != 0 {
			s := orLE(sig[32:])
			s.Add(s, orL)
			b := s.FillBytes(make([]byte, 32)) // big-endian; S + L < 2²⁵⁴
			for i := range 32 {
				sig[32+i] = b[31-i]
			}
		}
		if ops&opFlipASgn != 0 {
			pub[31] ^= 0x80
		}
		if ops&opFlipRSgn != 0 {
			sig[31] ^= 0x80
		}
		if ops&opFlipMsg != 0 && len(msg) > 0 {
			bit := int(ops>>10) % (8 * len(msg))
			msg = append([]byte(nil), msg...)
			msg[bit/8] ^= 1 << (bit % 8)
		}

		want := oracleVerify(pub, msg, sig)
		err := VerifyStrict(pub, msg, sig)
		if err != nil && !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("error does not wrap ErrInvalidSignature: %v", err)
		}
		if got := reasonOf(err); got != want {
			t.Fatalf("ops %#x: VerifyStrict: %s (%v), oracle: %s; pub %x sig %x msg %x", ops, got, err, want, pub, sig, msg)
		}
		if err == nil && !ed25519.Verify(pub, msg, sig) {
			t.Fatalf("accepted what crypto/ed25519.Verify rejects")
		}
		mutated := ops&(opTorsR|opSPlusL|opFlipASgn|opFlipRSgn) != 0 || (ops&opFlipMsg != 0 && len(msg) > 0)
		if !mutated {
			kb := k.Bytes()
			holds := (int(kb[0]&7)*torsA)%8 == 0
			if (want == rOK) != holds {
				t.Fatalf("oracle %s, but k·%d mod 8 = %d", want, torsA, (int(kb[0]&7)*torsA)%8)
			}
		}
	})
}

// FuzzVerifyStrictBytes feeds arbitrary bytes to VerifyStrict and checks its
// result (accepted, or the reason class) against the oracle.
func FuzzVerifyStrictBytes(f *testing.F) {
	signed := vecSigned(f)
	f.Add(unhex(f, vecPub1), signed, unhex(f, vecSig))
	for _, c := range [][2]string{
		{vecPub1, "b1c5bcac6211b9e588444546096a6b4a817476d8103a32084162df8641ce5f8b6634bc76884fb1abc5f1278799915f39b30bec48f02861507ce71c8d67b25112"},
		{vecPub1, "0100000000000000000000000000000000000000000000000000000000000000a466c59a42f6107cb6af91b61f753b1f0637a80cace2234de45f5254eb8da90d"},
		{vecPub1, "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7fef4e5f0ad5f8dcc6e01eceeca12eab1b0621a0be115e2a07239f73b87403a90c"},
		{vecT8, "f47e49f9d07ad2c1606b4d94067c41f9777d4ffda709b71da1d88628fce34d850600000000000000000000000000000000000000000000000000000000000000"},
		{"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "2f1132ca61ab38dff00f2fea3228f24c6c71d58085b80e47e19515cb27e8d0470400000000000000000000000000000000000000000000000000000000000000"},
	} {
		f.Add(unhex(f, c[0]), signed, unhex(f, c[1]))
	}
	// Mixed-order key: accepted (k ≡ 0 mod 8) and rejected (ErrEquation).
	f.Add(unhex(f, vecMixedPub), []byte(vecMixedMsgOK), unhex(f, vecMixedSigOK))
	f.Add(unhex(f, vecMixedPub), []byte(vecMixedMsgBad), unhex(f, vecMixedSigBad))
	f.Add([]byte{}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, pub, msg, sig []byte) {
		want := oracleVerify(pub, msg, sig)
		err := VerifyStrict(pub, msg, sig)
		if err != nil && !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("error does not wrap ErrInvalidSignature: %v", err)
		}
		if got := reasonOf(err); got != want {
			t.Fatalf("VerifyStrict: %s (%v), oracle: %s; pub %x sig %x msg %x", got, err, want, pub, sig, msg)
		}
	})
}
