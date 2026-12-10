package identity

// Cross-check of the strict Ed25519 rules implemented twice: here
// (ValidatePublicKey, VerifyStrict) and, privately, in the crypto/tls fork's
// raw public key profile (patch TLS-004, gen/tls/rpk_ed25519.go), which may
// not import ed3k packages. The fork's unexported functions are reached with
// go:linkname from this test only; both must agree, as accept/reject, on the
// spec vectors and on random and mutated inputs.

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	_ "unsafe" // go:linkname

	_ "mymule/ed3k/third_party/gen/tls" // links the fork's functions below
)

//go:linkname tlsCheckPublicKey mymule/ed3k/third_party/gen/tls.rpkCheckPublicKey
func tlsCheckPublicKey(pub []byte) error

//go:linkname tlsVerifySignature mymule/ed3k/third_party/gen/tls.rpkVerifySignature
func tlsVerifySignature(pub, msg, sig []byte) error

func crossCheckKey(t *testing.T, what string, pub []byte) {
	t.Helper()
	a, b := ValidatePublicKey(pub), tlsCheckPublicKey(pub)
	if (a == nil) != (b == nil) {
		t.Errorf("%s %x: identity %v, tls fork %v", what, pub, a, b)
	}
}

func crossCheckSig(t *testing.T, what string, pub, msg, sig []byte) bool {
	t.Helper()
	a, b := VerifyStrict(pub, msg, sig), tlsVerifySignature(pub, msg, sig)
	if (a == nil) != (b == nil) {
		t.Errorf("%s: identity %v, tls fork %v", what, a, b)
	}
	return a == nil
}

func TestTLSForkStrictEd25519CrossCheck(t *testing.T) {
	signed := vecSigned(t)
	if !crossCheckSig(t, "valid record", unhex(t, vecPub1), signed, unhex(t, vecSig)) {
		t.Error("valid record rejected")
	}
	rejected := []struct{ name, pub, sig string }{
		{"S not below L", vecPub1, "b1c5bcac6211b9e588444546096a6b4a817476d8103a32084162df8641ce5f8b" +
			"6634bc76884fb1abc5f1278799915f39b30bec48f02861507ce71c8d67b25112"},
		{"R of small order", vecPub1, "0100000000000000000000000000000000000000000000000000000000000000" +
			"a466c59a42f6107cb6af91b61f753b1f0637a80cace2234de45f5254eb8da90d"},
		{"R not canonical", vecPub1, "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" +
			"ef4e5f0ad5f8dcc6e01eceeca12eab1b0621a0be115e2a07239f73b87403a90c"},
		{"A of small order", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
			"f47e49f9d07ad2c1606b4d94067c41f9777d4ffda709b71da1d88628fce34d85" +
				"0600000000000000000000000000000000000000000000000000000000000000"},
		{"A not canonical", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			"2f1132ca61ab38dff00f2fea3228f24c6c71d58085b80e47e19515cb27e8d047" +
				"0400000000000000000000000000000000000000000000000000000000000000"},
	}
	for _, v := range rejected {
		if crossCheckSig(t, v.name, unhex(t, v.pub), signed, unhex(t, v.sig)) {
			t.Errorf("%s: accepted", v.name)
		}
		crossCheckKey(t, v.name+" key", unhex(t, v.pub))
		crossCheckKey(t, v.name+" R", unhex(t, v.sig)[:32])
	}
	// Mixed-order key: accepted for one message, rejected for the other.
	if !crossCheckSig(t, "mixed-order ok", unhex(t, vecMixedPub), []byte(vecMixedMsgOK), unhex(t, vecMixedSigOK)) {
		t.Error("mixed-order valid signature rejected")
	}
	if crossCheckSig(t, "mixed-order bad", unhex(t, vecMixedPub), []byte(vecMixedMsgBad), unhex(t, vecMixedSigBad)) {
		t.Error("mixed-order invalid signature accepted")
	}

	// Random keys and signatures, and random mutations of them.
	for i := range 2000 {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		msg := make([]byte, i%64)
		rand.Read(msg)
		sig := ed25519.Sign(priv, msg)
		crossCheckKey(t, "random key", pub)
		if !crossCheckSig(t, "random signature", pub, msg, sig) {
			t.Fatalf("valid random signature rejected")
		}
		// Flip one bit of key or signature, or use random 32-byte strings.
		p2, s2 := append([]byte(nil), pub...), append([]byte(nil), sig...)
		if i%2 == 0 {
			p2[i%32] ^= 1 << (i % 8)
		} else {
			s2[i%64] ^= 1 << (i % 8)
		}
		crossCheckKey(t, "mutated key", p2)
		crossCheckSig(t, "mutated", p2, msg, s2)
		r := make([]byte, 32)
		rand.Read(r)
		crossCheckKey(t, "random bytes", r)
		r[31] = 0xff // sign bit and y top bits set: often non-canonical
		crossCheckKey(t, "random bytes, top set", r)
	}
	// Short and long inputs.
	for _, n := range []int{0, 31, 33, 64} {
		crossCheckKey(t, "length", make([]byte, n))
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sig := ed25519.Sign(priv, nil)
	crossCheckSig(t, "63-byte signature", pub, nil, sig[:63])
	crossCheckSig(t, "65-byte signature", pub, nil, append(sig, 0))
}
