package handshake

import (
	"crypto"
	"crypto/cipher"
	"crypto/rand"
	tls "mymule/ed3k/third_party/gen/tls"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
)

var tls13CipherSuites = []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256}

type cipherSuiteTLS13 struct {
	ID     uint16
	KeyLen int
	AEAD   func(key, fixedNonce []byte) cipher.AEAD
	Hash   crypto.Hash
}

// ed3k QUIC-090: the tls fork's table (TLS-006) instead of go:linkname to
// crypto/tls.cipherSuitesTLS13.
func cipherSuiteTLS13ByID(id uint16) *cipherSuiteTLS13 {
	for _, v := range *tls.QUICCipherSuitesTLS13() {
		cs := (*cipherSuiteTLS13)(unsafe.Pointer(v))
		if cs.ID == id {
			return cs
		}
	}
	return nil
}

// ed3k QUIC-090: the tls fork's export (TLS-007) instead of go:linkname to
// crypto/tls.(*cipherSuiteTLS13).nextTrafficSecret.
func nextTrafficSecret(cs *cipherSuiteTLS13, trafficSecret []byte) []byte {
	return tls.QUICNextTrafficSecret(cs.ID, trafficSecret)
}

func TestHKDF(t *testing.T) {
	for _, id := range tls13CipherSuites {
		t.Run(tls.CipherSuiteName(id), func(t *testing.T) {
			cs := cipherSuiteTLS13ByID(id)
			secret := make([]byte, cs.Hash.Size())
			rand.Read(secret)
			expected := nextTrafficSecret(cs, secret)
			expanded := hkdfExpandLabel(cs.Hash, secret, nil, "traffic upd", cs.Hash.Size())
			require.Equal(t, expected, expanded)
		})
	}
}

// As of Go 1.24, the standard library and our implementation of hkdfExpandLabel should provide the same performance.
func BenchmarkHKDFExpandLabelStandardLibrary(b *testing.B) {
	for _, id := range tls13CipherSuites {
		b.Run(tls.CipherSuiteName(id), func(b *testing.B) { benchmarkHKDFExpandLabel(b, id, true) })
	}
}

func BenchmarkHKDFExpandLabelOurs(b *testing.B) {
	for _, id := range tls13CipherSuites {
		b.Run(tls.CipherSuiteName(id), func(b *testing.B) { benchmarkHKDFExpandLabel(b, id, false) })
	}
}

func benchmarkHKDFExpandLabel(b *testing.B, cipherSuite uint16, useStdLib bool) {
	b.ReportAllocs()
	cs := cipherSuiteTLS13ByID(cipherSuite)
	secret := make([]byte, 32)
	rand.Read(secret)

	for b.Loop() {
		if useStdLib {
			nextTrafficSecret(cs, secret)
		} else {
			hkdfExpandLabel(cs.Hash, secret, nil, "traffic upd", cs.Hash.Size())
		}
	}
}
