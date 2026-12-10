package qtls

import (
	"fmt"
	tls "mymule/ed3k/third_party/gen/tls"
)

// ed3k QUIC-001: pointers to the tls fork's tables (TLS-006) instead of
// go:linkname to crypto/tls.
var (
	cipherSuitesTLS13             = tls.QUICCipherSuitesTLS13()
	defaultCipherSuitesTLS13      = tls.QUICDefaultCipherSuitesTLS13()
	defaultCipherSuitesTLS13NoAES = tls.QUICDefaultCipherSuitesTLS13NoAES()
)

var cipherSuitesModified bool

// SetCipherSuite modifies the cipherSuiteTLS13 slice of cipher suites inside qtls
// such that it only contains the cipher suite with the chosen id.
// The reset function returned resets them back to the original value.
func SetCipherSuite(id uint16) (reset func()) {
	if cipherSuitesModified {
		panic("cipher suites modified multiple times without resetting")
	}
	cipherSuitesModified = true

	origCipherSuitesTLS13 := append((*cipherSuitesTLS13)[:0:0], *cipherSuitesTLS13...)
	origDefaultCipherSuitesTLS13 := append([]uint16{}, *defaultCipherSuitesTLS13...)
	origDefaultCipherSuitesTLS13NoAES := append([]uint16{}, *defaultCipherSuitesTLS13NoAES...)
	// The order is given by the order of the slice elements in cipherSuitesTLS13 in qtls.
	switch id {
	case tls.TLS_AES_128_GCM_SHA256:
		*cipherSuitesTLS13 = (*cipherSuitesTLS13)[:1]
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		*cipherSuitesTLS13 = (*cipherSuitesTLS13)[1:2]
	case tls.TLS_AES_256_GCM_SHA384:
		*cipherSuitesTLS13 = (*cipherSuitesTLS13)[2:]
	default:
		panic(fmt.Sprintf("unexpected cipher suite: %d", id))
	}
	*defaultCipherSuitesTLS13 = []uint16{id}
	*defaultCipherSuitesTLS13NoAES = []uint16{id}

	return func() {
		*cipherSuitesTLS13 = origCipherSuitesTLS13
		*defaultCipherSuitesTLS13 = origDefaultCipherSuitesTLS13
		*defaultCipherSuitesTLS13NoAES = origDefaultCipherSuitesTLS13NoAES
		cipherSuitesModified = false
	}
}
