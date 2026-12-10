// Added by the ed3k fork (not upstream Go); distributed under the same
// license as the rest of this package, found in the LICENSE file.

// ed3k TLS-004 tests: strict Ed25519 keys and CertificateVerify signatures.
// Vectors from ed3k/testdata/vectors-v1-excerpt.md (§10.7 rejected forms).

package tls

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/hex"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"filippo.io/edwards25519"
)

func rpkUnhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const (
	rpkVecPub  = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	rpkVecSeed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	rpkVecBody = "08808cbbd60612460a20453b9482e0d4f14e084be18f10b4b16b0f61bfa2ffae0f6e48fc4a0e9bc3e394" +
		"10101a205468652e4269675f536c65657020283139343629205b31303830705d2e6d6b76"
	rpkVecSig = "b1c5bcac6211b9e588444546096a6b4a817476d8103a32084162df8641ce5f8b" +
		"7960c6196eec9e53ef5430e4ba978024b30bec48f02861507ce71c8d67b25102"
)

func rpkVecSigned(t testing.TB) []byte {
	m := []byte("ed3k v1 record")
	m = append(m, 0x02)
	m = append(m, rpkUnhex(t, "f797b920611f6bebcb89cad846086177")...)
	return append(m, rpkUnhex(t, rpkVecBody)...)
}

// rpkRejectedSignatures are the five forms of the excerpt: for each the
// cofactorless equation holds once the named check is skipped.
var rpkRejectedSignatures = []struct{ name, pub, sig string }{
	{"S not below L", rpkVecPub,
		"b1c5bcac6211b9e588444546096a6b4a817476d8103a32084162df8641ce5f8b6634bc76884fb1abc5f1278799915f39b30bec48f02861507ce71c8d67b25112"},
	{"R of small order", rpkVecPub,
		"0100000000000000000000000000000000000000000000000000000000000000a466c59a42f6107cb6af91b61f753b1f0637a80cace2234de45f5254eb8da90d"},
	{"R not canonical", rpkVecPub,
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7fef4e5f0ad5f8dcc6e01eceeca12eab1b0621a0be115e2a07239f73b87403a90c"},
	{"A of small order", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"f47e49f9d07ad2c1606b4d94067c41f9777d4ffda709b71da1d88628fce34d850600000000000000000000000000000000000000000000000000000000000000"},
	{"A not canonical", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		"2f1132ca61ab38dff00f2fea3228f24c6c71d58085b80e47e19515cb27e8d0470400000000000000000000000000000000000000000000000000000000000000"},
}

func TestRPKStrictSignatureVectors(t *testing.T) {
	msg := rpkVecSigned(t)
	if err := rpkVerifySignature(rpkUnhex(t, rpkVecPub), msg, rpkUnhex(t, rpkVecSig)); err != nil {
		t.Fatalf("valid record rejected: %v", err)
	}
	if err := rpkCheckPublicKey(rpkUnhex(t, rpkVecPub)); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}
	for _, v := range rpkRejectedSignatures {
		if err := rpkVerifySignature(rpkUnhex(t, v.pub), msg, rpkUnhex(t, v.sig)); err == nil {
			t.Errorf("%s: accepted", v.name)
		}
	}
	if err := rpkVerifySignature(rpkUnhex(t, rpkVecPub), msg, rpkUnhex(t, rpkVecSig)[:63]); err == nil {
		t.Error("63-byte signature accepted")
	}
}

// rpkBadKeys are 32-byte public keys §4.1/§10.7 reject.
var rpkBadKeys = []struct{ name, key string }{
	{"identity (small order)", "0100000000000000000000000000000000000000000000000000000000000000"},
	{"order 8", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"},
	{"order 4, y = 0", "0000000000000000000000000000000000000000000000000000000000000000"},
	{"y = p (non-canonical)", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{"y = p, sign set (non-canonical)", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
	{"identity as y = 1 + p", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{"x = 0 with sign bit", "0100000000000000000000000000000000000000000000000000000000000080"},
	{"off curve, y = 2", "0200000000000000000000000000000000000000000000000000000000000000"},
}

func TestRPKStrictPublicKeys(t *testing.T) {
	if _, err := new(edwards25519.Point).SetBytes(rpkUnhex(t, rpkBadKeys[7].key)); err == nil {
		t.Fatal("test vector y = 2 is on the curve")
	}
	for _, k := range rpkBadKeys {
		if err := rpkCheckPublicKey(rpkUnhex(t, k.key)); err == nil {
			t.Errorf("%s: accepted", k.name)
		}
	}
	for _, n := range []int{0, 31, 33} {
		if rpkCheckPublicKey(make([]byte, n)) == nil {
			t.Errorf("%d-byte key accepted", n)
		}
	}
	for range 200 {
		pub := rpkNewKey(t).Public().(ed25519.PublicKey)
		if err := rpkCheckPublicKey(pub); err != nil {
			t.Fatalf("random key %x rejected: %v", pub, err)
		}
	}
}

// rpkFixedKeySigner presents an arbitrary public key and signs with sign.
type rpkFixedKeySigner struct {
	pub  ed25519.PublicKey
	sign func(msg []byte) []byte
}

func (s rpkFixedKeySigner) Public() crypto.PublicKey { return s.pub }
func (s rpkFixedKeySigner) Sign(_ io.Reader, msg []byte, _ crypto.SignerOpts) ([]byte, error) {
	return s.sign(msg), nil
}

// TestRPKBadPeerKeysInHandshake: a peer presenting a rejected key fails the
// handshake with bad_certificate before Verify runs, in both directions.
func TestRPKBadPeerKeysInHandshake(t *testing.T) {
	for _, k := range rpkBadKeys {
		t.Run(k.name, func(t *testing.T) {
			bad := rpkFixedKeySigner{rpkUnhex(t, k.key), func([]byte) []byte { return make([]byte, 64) }}
			good := rpkNewKey(t)
			var cn, sn atomic.Int32

			res := rpkRun(t, rpkTestConfig(good, rpkExpect(bad.pub, &cn)), rpkTestConfig(bad, rpkExpect(nil, &sn)))
			rpkWantErr(t, "client", res.clientErr, "invalid peer raw public key")
			rpkWantErr(t, "server", res.serverErr, "bad certificate")
			rpkAssertOnlyHelloAndAlert(t, res.clientWrote)

			res = rpkRun(t, rpkTestConfig(bad, rpkExpect(good.Public().(ed25519.PublicKey), &cn)), rpkTestConfig(good, rpkExpect(bad.pub, &sn)))
			rpkWantErr(t, "server", res.serverErr, "invalid peer raw public key")
			rpkWantErr(t, "client", res.clientErr, "bad certificate")
			if cn.Load() != 1 || sn.Load() != 0 {
				t.Errorf("Verify calls: client %d (want 1, the good server), server %d (want 0)", cn.Load(), sn.Load())
			}
		})
	}
}

// rpkSmallOrderRSigner signs with R = identity and S = k·a mod L, which
// satisfies the cofactorless equation [S]B = R + [k]A without being a
// valid signature under §10.7.
func rpkSmallOrderRSigner(t testing.TB, priv ed25519.PrivateKey) func([]byte) []byte {
	h := sha512.Sum512(priv.Seed())
	a, err := new(edwards25519.Scalar).SetBytesWithClamping(h[:32])
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	return func(msg []byte) []byte {
		R := edwards25519.NewIdentityPoint().Bytes()
		d := sha512.New()
		d.Write(R)
		d.Write(pub)
		d.Write(msg)
		k, err := new(edwards25519.Scalar).SetUniformBytes(d.Sum(nil))
		if err != nil {
			panic(err)
		}
		return append(R, new(edwards25519.Scalar).Multiply(k, a).Bytes()...)
	}
}

func TestRPKForgedCertificateVerify(t *testing.T) {
	msg := []byte("any transcript")

	// The identity key with R = identity, S = 0: crypto/ed25519 accepts it
	// for every message, the strict rules do not.
	identity := rpkUnhex(t, rpkBadKeys[0].key)
	forged := append(slices.Clone(identity), make([]byte, 32)...)
	if !ed25519.Verify(identity, msg, forged) {
		t.Fatal("premise: crypto/ed25519 should accept the identity forgery")
	}
	if rpkVerifySignature(identity, msg, forged) == nil {
		t.Error("identity forgery accepted")
	}

	// A real key with a small-order R: crypto/ed25519 accepts, strict does not.
	priv := rpkNewKey(t)
	sign := rpkSmallOrderRSigner(t, priv)
	if sig := sign(msg); !ed25519.Verify(priv.Public().(ed25519.PublicKey), msg, sig) {
		t.Fatal("premise: crypto/ed25519 should accept the small-order R signature")
	} else if rpkVerifySignature(priv.Public().(ed25519.PublicKey), msg, sig) == nil {
		t.Error("small-order R signature accepted")
	}

	t.Run("identity key in handshake", func(t *testing.T) {
		signer := rpkFixedKeySigner{identity, func([]byte) []byte { return forged }}
		var cn, sn atomic.Int32
		res := rpkRun(t, rpkTestConfig(rpkNewKey(t), rpkExpect(identity, &cn)), rpkTestConfig(signer, rpkExpect(nil, &sn)))
		rpkWantErr(t, "client", res.clientErr, "invalid peer raw public key")
		if cn.Load() != 0 || res.client.PeerRawPublicKey != nil {
			t.Error("identity key reached Verify or ConnectionState")
		}
	})
	t.Run("small-order R by the server", func(t *testing.T) {
		signer := rpkFixedKeySigner{priv.Public().(ed25519.PublicKey), sign}
		var cn, sn atomic.Int32
		ck := rpkNewKey(t)
		res := rpkRun(t, rpkTestConfig(ck, rpkExpect(signer.pub, &cn)), rpkTestConfig(signer, rpkExpect(ck.Public().(ed25519.PublicKey), &sn)))
		rpkWantErr(t, "client", res.clientErr, "invalid signature by the peer raw public key")
		rpkWantErr(t, "server", res.serverErr, "error decrypting message")
		if res.client.PeerRawPublicKey != nil {
			t.Error("forged server exposed")
		}
		rpkAssertOnlyHelloAndAlert(t, res.clientWrote)
	})
	t.Run("small-order R by the client", func(t *testing.T) {
		signer := rpkFixedKeySigner{priv.Public().(ed25519.PublicKey), sign}
		var cn, sn atomic.Int32
		sk := rpkNewKey(t)
		res := rpkRun(t, rpkTestConfig(signer, rpkExpect(sk.Public().(ed25519.PublicKey), &cn)), rpkTestConfig(sk, rpkExpect(signer.pub, &sn)))
		rpkWantErr(t, "server", res.serverErr, "invalid signature by the peer raw public key")
		if res.server.PeerRawPublicKey != nil {
			t.Error("forged client exposed")
		}
	})
}

// FuzzRPKPeerCertificate processes arbitrary Certificate messages as the
// peer's in raw public key mode.
func FuzzRPKPeerCertificate(f *testing.F) {
	pub := rpkUnhex(f, rpkVecPub)
	for _, cert := range [][][]byte{
		{rpkSPKI(pub)},
		{rpkSPKI(make([]byte, 32))},
		{rpkSPKI(rpkUnhex(f, rpkBadKeys[0].key))},
		{rpkSPKI(pub), rpkSPKI(pub)},
		{append(rpkSPKI(pub), 0)},
		{},
	} {
		m := &certificateMsgTLS13{certificate: Certificate{Certificate: cert}}
		b, err := m.marshal()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var m certificateMsgTLS13
		if !m.unmarshal(data) {
			return
		}
		var calls int
		var seen []byte
		config := rpkTestConfig(ed25519.NewKeyFromSeed(make([]byte, 32)), func(k ed25519.PublicKey) error {
			calls++
			seen = slices.Clone(k)
			return nil
		})
		c := &Conn{conn: rpkDiscardConn{}, config: config}
		got, err := c.rpkPeerKey(&m)

		certs := m.certificate.Certificate
		want := !m.ocspStapling && !m.scts && len(certs) == 1 &&
			len(certs[0]) == 44 && bytes.HasPrefix(certs[0], ed25519SPKIPrefix) &&
			rpkCheckPublicKey(certs[0][12:]) == nil
		if (err == nil) != want {
			t.Fatalf("rpkPeerKey error %v, oracle accepts %v", err, want)
		}
		if err != nil {
			if calls != 0 {
				t.Fatal("Verify called for a rejected certificate")
			}
			return
		}
		if calls != 1 || !bytes.Equal(seen, got) || !bytes.Equal(got, certs[0][12:]) {
			t.Fatalf("key %x, Verify calls %d with %x", got, calls, seen)
		}
	})
}
