// Added by the ed3k fork (not upstream Go); distributed under the same
// license as the rest of this package, found in the LICENSE file.

// ed3k TLS-002: the RFC 7250 certificate type extensions,
// client_certificate_type (19) and server_certificate_type (20).
//
// In TLS 1.3 they may appear only in the ClientHello (a list of offered
// types) and in EncryptedExtensions (the one selected type); RFC 8446,
// Section 4.2. Every other message that carries extensions rejects them (see
// the unmarshal functions in handshake_messages.go). A client that receives a
// selection it did not solicit aborts (checkEncryptedExtensionsCertTypes).
// Using the extensions (the raw public key profile) is TLS-003.

package tls

import (
	"errors"
	"slices"

	"golang.org/x/crypto/cryptobyte"
)

// RFC 7250 extension code points (IANA TLS ExtensionType Values).
const (
	extensionClientCertificateType uint16 = 19
	extensionServerCertificateType uint16 = 20
)

// Certificate types (IANA TLS Certificate Types registry).
const (
	certificateTypeX509         uint8 = 0
	certificateTypeRawPublicKey uint8 = 2
)

// marshalCertTypeList writes a ClientHello certificate type extension
// (RFC 7250, Section 4.1: a uint8-length-prefixed list of uint8 types). A nil
// or empty list writes nothing: the extension is absent.
func marshalCertTypeList(b *cryptobyte.Builder, extension uint16, types []uint8) {
	if len(types) == 0 {
		return
	}
	b.AddUint16(extension)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(types)
		})
	})
}

// unmarshalCertTypeList reads the list of a ClientHello certificate type
// extension. An empty list or a type listed twice is malformed. The caller
// checks that nothing follows the list.
func unmarshalCertTypeList(s *cryptobyte.String) ([]uint8, bool) {
	var list []uint8
	if !readUint8LengthPrefixed(s, &list) || len(list) == 0 {
		return nil, false
	}
	for i, t := range list {
		if slices.Contains(list[:i], t) {
			return nil, false
		}
	}
	return slices.Clone(list), true
}

// checkEncryptedExtensionsCertTypes rejects a certificate type selection in
// the server's EncryptedExtensions that the client did not solicit: the
// extension without the matching ClientHello offer (unsupported_extension,
// RFC 8446, Section 4.2), or a selected type that was not offered
// (illegal_parameter).
func (c *Conn) checkEncryptedExtensionsCertTypes(hello *clientHelloMsg, ee *encryptedExtensionsMsg) error {
	for _, x := range []struct {
		present  bool
		selected uint8
		offered  []uint8
	}{
		{ee.hasClientCertType, ee.clientCertType, hello.clientCertTypes},
		{ee.hasServerCertType, ee.serverCertType, hello.serverCertTypes},
	} {
		if !x.present {
			continue
		}
		if len(x.offered) == 0 {
			c.sendAlert(alertUnsupportedExtension)
			return errors.New("tls: server sent an unsolicited certificate type extension")
		}
		if !slices.Contains(x.offered, x.selected) {
			c.sendAlert(alertIllegalParameter)
			return errors.New("tls: server selected a certificate type that was not offered")
		}
	}
	return nil
}
