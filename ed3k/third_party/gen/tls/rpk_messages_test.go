// Added by the ed3k fork (not upstream Go); distributed under the same
// license as the rest of this package, found in the LICENSE file.

// ed3k TLS-002 tests: parsing of the RFC 7250 certificate type extensions.

package tls

import (
	"bytes"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// rpkDiscardConn is a net.Conn that discards writes, for calling Conn
// methods that may send an alert.
type rpkDiscardConn struct{ net.Conn }

func (rpkDiscardConn) Write(b []byte) (int, error) { return len(b), nil }
func (rpkDiscardConn) Close() error                { return nil }

// rpkExt encodes one extension: type, uint16 length, body.
func rpkExt(typ uint16, body []byte) []byte {
	return append([]byte{byte(typ >> 8), byte(typ), byte(len(body) >> 8), byte(len(body))}, body...)
}

// rpkHandshakeMsg wraps a handshake body in its type and uint24 length.
func rpkHandshakeMsg(typ uint8, body []byte) []byte {
	n := len(body)
	return append([]byte{typ, byte(n >> 16), byte(n >> 8), byte(n)}, body...)
}

// rpkExtBlock prefixes concatenated extensions with their uint16 length.
func rpkExtBlock(exts ...[]byte) []byte {
	all := bytes.Join(exts, nil)
	return append([]byte{byte(len(all) >> 8), byte(len(all))}, all...)
}

// rpkCraftClientHello builds a minimal ClientHello carrying exts.
func rpkCraftClientHello(exts ...[]byte) []byte {
	var b []byte
	b = append(b, 0x03, 0x03)              // legacy_version
	b = append(b, make([]byte, 32)...)     // random
	b = append(b, 0)                       // legacy_session_id
	b = append(b, 0, 2, 0x13, 0x01)        // cipher_suites
	b = append(b, 1, 0)                    // legacy_compression_methods
	b = append(b, rpkExtBlock(exts...)...) // extensions
	return rpkHandshakeMsg(typeClientHello, b)
}

// rpkCraftEncryptedExtensions builds an EncryptedExtensions carrying exts.
func rpkCraftEncryptedExtensions(exts ...[]byte) []byte {
	return rpkHandshakeMsg(typeEncryptedExtensions, rpkExtBlock(exts...))
}

func TestRPKClientHelloCertTypeParsing(t *testing.T) {
	for _, tc := range []struct {
		name       string
		exts       [][]byte
		ok         bool
		client     []uint8
		server     []uint8
		wantAbsent bool
	}{
		{"absent", nil, true, nil, nil, true},
		{"client rpk", [][]byte{rpkExt(19, []byte{1, 2})}, true, []uint8{2}, nil, false},
		{"server x509 and rpk", [][]byte{rpkExt(20, []byte{2, 0, 2})}, true, nil, []uint8{0, 2}, false},
		{"both", [][]byte{rpkExt(19, []byte{1, 2}), rpkExt(20, []byte{1, 2})}, true, []uint8{2}, []uint8{2}, false},
		{"empty list", [][]byte{rpkExt(19, []byte{0})}, false, nil, nil, false},
		{"empty body", [][]byte{rpkExt(20, nil)}, false, nil, nil, false},
		{"list longer than body", [][]byte{rpkExt(19, []byte{2, 2})}, false, nil, nil, false},
		{"trailing byte", [][]byte{rpkExt(20, []byte{1, 2, 0})}, false, nil, nil, false},
		{"type listed twice", [][]byte{rpkExt(19, []byte{2, 2, 2})}, false, nil, nil, false},
		{"duplicate extension", [][]byte{rpkExt(19, []byte{1, 2}), rpkExt(19, []byte{1, 2})}, false, nil, nil, false},
		{"duplicate server extension", [][]byte{rpkExt(20, []byte{1, 2}), rpkExt(20, []byte{1, 0})}, false, nil, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m clientHelloMsg
			ok := m.unmarshal(rpkCraftClientHello(tc.exts...))
			if ok != tc.ok {
				t.Fatalf("unmarshal = %v, want %v", ok, tc.ok)
			}
			if !ok {
				return
			}
			if !slices.Equal(m.clientCertTypes, tc.client) || !slices.Equal(m.serverCertTypes, tc.server) {
				t.Fatalf("got client %v server %v, want %v %v", m.clientCertTypes, m.serverCertTypes, tc.client, tc.server)
			}
			if tc.wantAbsent && (m.clientCertTypes != nil || m.serverCertTypes != nil) {
				t.Fatal("absent extensions parsed as present")
			}
			// Round trip through marshal.
			b, err := m.marshal()
			if err != nil {
				t.Fatal(err)
			}
			var m2 clientHelloMsg
			if !m2.unmarshal(b) || !slices.Equal(m2.clientCertTypes, tc.client) || !slices.Equal(m2.serverCertTypes, tc.server) {
				t.Fatalf("round trip lost the certificate types: %v %v", m2.clientCertTypes, m2.serverCertTypes)
			}
			if c := m.clone(); !slices.Equal(c.clientCertTypes, tc.client) || !slices.Equal(c.serverCertTypes, tc.server) {
				t.Fatal("clone lost the certificate types")
			}
		})
	}
}

func TestRPKEncryptedExtensionsCertTypeParsing(t *testing.T) {
	for _, tc := range []struct {
		name           string
		exts           [][]byte
		ok             bool
		hasC, hasS     bool
		client, server uint8
	}{
		{"absent", nil, true, false, false, 0, 0},
		{"client rpk", [][]byte{rpkExt(19, []byte{2})}, true, true, false, 2, 0},
		{"server x509", [][]byte{rpkExt(20, []byte{0})}, true, false, true, 0, 0},
		{"both", [][]byte{rpkExt(19, []byte{2}), rpkExt(20, []byte{2})}, true, true, true, 2, 2},
		{"empty body", [][]byte{rpkExt(19, nil)}, false, false, false, 0, 0},
		{"list form", [][]byte{rpkExt(20, []byte{1, 2})}, false, false, false, 0, 0},
		{"duplicate extension", [][]byte{rpkExt(20, []byte{2}), rpkExt(20, []byte{2})}, false, false, false, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m encryptedExtensionsMsg
			ok := m.unmarshal(rpkCraftEncryptedExtensions(tc.exts...))
			if ok != tc.ok {
				t.Fatalf("unmarshal = %v, want %v", ok, tc.ok)
			}
			if !ok {
				return
			}
			if m.hasClientCertType != tc.hasC || m.hasServerCertType != tc.hasS ||
				m.clientCertType != tc.client || m.serverCertType != tc.server {
				t.Fatalf("got %+v", m)
			}
			b, err := m.marshal()
			if err != nil {
				t.Fatal(err)
			}
			var m2 encryptedExtensionsMsg
			if !m2.unmarshal(b) || !reflect.DeepEqual(m2, m) {
				t.Fatalf("round trip: got %+v, want %+v", m2, m)
			}
		})
	}
}

// TestRPKCertTypeExtensionsElsewhere checks that 19 and 20 are rejected in
// every other message that carries extensions (RFC 8446, Section 4.2), in
// particular client_certificate_type in a CertificateRequest.
func TestRPKCertTypeExtensionsElsewhere(t *testing.T) {
	for _, ext := range []uint16{19, 20} {
		body := rpkExt(ext, []byte{2})
		sigAlgs := rpkExt(extensionSignatureAlgorithms, []byte{0, 2, 0x08, 0x07})
		for _, tc := range []struct {
			name   string
			msg    []byte
			parsed handshakeMessage
		}{
			{"CertificateRequest", rpkHandshakeMsg(typeCertificateRequest,
				append([]byte{0}, rpkExtBlock(sigAlgs, body)...)), new(certificateRequestMsgTLS13)},
			{"NewSessionTicket", rpkHandshakeMsg(typeNewSessionTicket,
				append([]byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'x'}, rpkExtBlock(body)...)), new(newSessionTicketMsgTLS13)},
			{"Certificate entry", rpkHandshakeMsg(typeCertificate, rpkCertificateBody([]byte{1, 2, 3}, rpkExtBlock(body))),
				new(certificateMsgTLS13)},
			{"ServerHello", rpkHandshakeMsg(typeServerHello, append(append([]byte{0x03, 0x03}, make([]byte, 32)...),
				append([]byte{0, 0x13, 0x01, 0}, rpkExtBlock(rpkExt(extensionSupportedVersions, []byte{3, 4}), body)...)...)),
				new(serverHelloMsg)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.parsed.unmarshal(tc.msg) {
					t.Fatalf("extension %d accepted in %s", ext, tc.name)
				}
				// Sanity: the same message without the extension parses.
				clean := bytes.Replace(tc.msg, body, nil, 1)
				clean = rpkFixLengths(t, tc.name, clean, len(body))
				if !tc.parsed.unmarshal(clean) {
					t.Fatalf("%s without the extension does not parse", tc.name)
				}
			})
		}
	}
}

// rpkCertificateBody builds a TLS 1.3 Certificate body: empty context, one
// entry with the given cert_data and extension block.
func rpkCertificateBody(cert, extBlock []byte) []byte {
	entry := append([]byte{byte(len(cert) >> 16), byte(len(cert) >> 8), byte(len(cert))}, cert...)
	entry = append(entry, extBlock...)
	return append([]byte{0, byte(len(entry) >> 16), byte(len(entry) >> 8), byte(len(entry))}, entry...)
}

// rpkFixLengths rebuilds the crafted messages of
// TestRPKCertTypeExtensionsElsewhere after removing removed bytes of one
// extension, by fixing every length field that covered it.
func rpkFixLengths(t *testing.T, name string, msg []byte, removed int) []byte {
	t.Helper()
	fix16 := func(off int) {
		n := int(msg[off])<<8 | int(msg[off+1])
		n -= removed
		msg[off], msg[off+1] = byte(n>>8), byte(n)
	}
	fix24 := func(off int) {
		n := int(msg[off])<<16 | int(msg[off+1])<<8 | int(msg[off+2])
		n -= removed
		msg[off], msg[off+1], msg[off+2] = byte(n>>16), byte(n>>8), byte(n)
	}
	fix24(1) // handshake length
	switch name {
	case "CertificateRequest":
		fix16(5)
	case "NewSessionTicket":
		fix16(16)
	case "Certificate entry":
		fix24(5)            // certificate_list
		fix16(len(msg) - 2) // entry extensions (now empty, last field)
	case "ServerHello":
		fix16(4 + 2 + 32 + 1 + 2 + 1)
	}
	return msg
}

func TestRPKCertTypeNotOffered(t *testing.T) {
	c := &Conn{conn: rpkDiscardConn{}, config: testConfigClient}
	hello := &clientHelloMsg{serverCertTypes: []uint8{2}}
	ee := &encryptedExtensionsMsg{hasServerCertType: true, serverCertType: 0}
	err := c.checkEncryptedExtensionsCertTypes(hello, ee)
	if err == nil || !strings.Contains(err.Error(), "not offered") {
		t.Fatalf("error = %v, want not offered", err)
	}
	ee.serverCertType = 2
	c = &Conn{conn: rpkDiscardConn{}, config: testConfigClient}
	if err := c.checkEncryptedExtensionsCertTypes(hello, ee); err != nil {
		t.Fatalf("offered type rejected: %v", err)
	}
}

// rpkValidCertTypeList is the test's own oracle for a ClientHello
// certificate type extension body.
func rpkValidCertTypeList(b []byte) bool {
	if len(b) < 2 || int(b[0]) != len(b)-1 {
		return false
	}
	list := b[1:]
	for i := range list {
		if slices.Contains(list[:i], list[i]) {
			return false
		}
	}
	return true
}

func FuzzRPKClientHelloCertTypes(f *testing.F) {
	f.Add([]byte{1, 2}, []byte{1, 2})
	f.Add([]byte{2, 0, 2}, []byte{0})
	f.Add([]byte{}, []byte{2, 2, 2})
	f.Add([]byte{3, 0, 1, 2}, []byte{1, 2, 9})
	f.Fuzz(func(t *testing.T, c, s []byte) {
		if len(c) > 300 || len(s) > 300 {
			return
		}
		msg := rpkCraftClientHello(rpkExt(19, c), rpkExt(20, s))
		var m clientHelloMsg
		ok := m.unmarshal(msg)
		want := rpkValidCertTypeList(c) && rpkValidCertTypeList(s)
		if ok != want {
			t.Fatalf("unmarshal(%x, %x) = %v, oracle %v", c, s, ok, want)
		}
		if !ok {
			return
		}
		if !bytes.Equal(m.clientCertTypes, c[1:]) || !bytes.Equal(m.serverCertTypes, s[1:]) {
			t.Fatalf("parsed %v %v from %x %x", m.clientCertTypes, m.serverCertTypes, c, s)
		}
		b, err := m.marshal()
		if err != nil {
			t.Fatal(err)
		}
		var m2 clientHelloMsg
		if !m2.unmarshal(b) || !bytes.Equal(m2.clientCertTypes, m.clientCertTypes) || !bytes.Equal(m2.serverCertTypes, m.serverCertTypes) {
			t.Fatal("round trip changed the certificate types")
		}
	})
}

func FuzzRPKEncryptedExtensionsCertTypes(f *testing.F) {
	f.Add([]byte{2}, []byte{2})
	f.Add([]byte{}, []byte{0})
	f.Add([]byte{1, 2}, []byte{2, 2})
	f.Fuzz(func(t *testing.T, c, s []byte) {
		if len(c) > 300 || len(s) > 300 {
			return
		}
		var m encryptedExtensionsMsg
		ok := m.unmarshal(rpkCraftEncryptedExtensions(rpkExt(19, c), rpkExt(20, s)))
		if want := len(c) == 1 && len(s) == 1; ok != want {
			t.Fatalf("unmarshal(%x, %x) = %v, oracle %v", c, s, ok, want)
		}
		if !ok {
			return
		}
		if !m.hasClientCertType || !m.hasServerCertType || m.clientCertType != c[0] || m.serverCertType != s[0] {
			t.Fatalf("parsed %+v from %x %x", m, c, s)
		}
		b, err := m.marshal()
		if err != nil {
			t.Fatal(err)
		}
		var m2 encryptedExtensionsMsg
		if !m2.unmarshal(b) || !reflect.DeepEqual(m2, m) {
			t.Fatal("round trip changed the message")
		}
	})
}

func TestRPKClientHelloRetryCertTypes(t *testing.T) {
	first := &clientHelloMsg{
		clientCertTypes: []uint8{certificateTypeRawPublicKey},
		serverCertTypes: []uint8{certificateTypeRawPublicKey},
	}
	second := *first
	if illegalClientHelloChange(&second, first) {
		t.Fatal("identical certificate types rejected")
	}
	second.clientCertTypes = nil
	if !illegalClientHelloChange(&second, first) {
		t.Error("change to client_certificate_type accepted")
	}
	second = *first
	second.serverCertTypes = []uint8{certificateTypeX509}
	if !illegalClientHelloChange(&second, first) {
		t.Error("change to server_certificate_type accepted")
	}
}
