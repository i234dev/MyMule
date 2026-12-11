// Added by the ed3k fork (not upstream Go); distributed under the same
// license as the rest of this package, found in the LICENSE file.

// ed3k TLS-003: the RFC 7250 raw public key profile of ed3k (Protocol.md
// §4.1). With Config.RawPublicKeys set, a connection is TLS 1.3 only, uses
// X25519 only, sends no server_name, and authenticates both sides with a raw
// Ed25519 public key carried as the single SubjectPublicKeyInfo of the
// Certificate message; X.509 is never used or accepted. The handshake files
// call into this file at points marked "ed3k TLS-003".
//
// Design reference (read, nothing copied): quic-go-ton tls/rpk.go, commit
// f2ad8f9 (MIT). Unlike it, Verify and the local key are mandatory, the
// client requires a CertificateRequest, the server always requests the
// client's key, and the peer key is exposed in ConnectionState only after
// CertificateVerify and Finished have both been verified.

package tls

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"errors"
	"hash"
	"slices"
)

// RawPublicKeyConfig is ed3k's RFC 7250 raw public key profile. Setting
// Config.RawPublicKeys to a non-nil value enables it for both client and
// server connections:
//
//   - TLS 1.3 only (MinVersion must be VersionTLS13), X25519 only, Ed25519
//     signatures only;
//   - both sides send a raw Ed25519 public key and prove possession of it
//     (mutual authentication is mandatory, Config.ClientAuth is ignored);
//   - no X.509: Certificates, GetCertificate, GetClientCertificate, RootCAs,
//     ClientCAs, InsecureSkipVerify, VerifyPeerCertificate and
//     VerifyConnection are not used;
//   - the client sends no server_name, whatever ServerName says;
//   - no session resumption and no 0-RTT;
//   - Encrypted Client Hello cannot be configured.
//
// The peer's Certificate is checked for strict Ed25519 encoding. Verify
// runs only after a valid CertificateVerify, and still before a client
// sends its own key. The peer key is available in ConnectionState after
// the peer's Finished has also been verified. Check HandshakeComplete
// before relying on the peer's identity.
type RawPublicKeyConfig struct {
	// PrivateKey is this endpoint's identity key; it signs the
	// CertificateVerify. Its Public method must return an ed25519.PublicKey
	// and it must sign with pure Ed25519 when given crypto.Hash(0) options.
	// ed25519.PrivateKey qualifies. Required.
	PrivateKey crypto.Signer

	// Verify is called with a copy of the peer's raw public key, after the
	// strict key checks and successful verification of CertificateVerify.
	// A non-nil error aborts the handshake with bad_certificate. A client
	// uses it to compare the server's key (or node ID) with the expected one.
	// Required.
	Verify func(peer ed25519.PublicKey) error
}

// clone returns a shallow copy of r (nil for nil).
func (r *RawPublicKeyConfig) clone() *RawPublicKeyConfig {
	if r == nil {
		return nil
	}
	c := *r
	return &c
}

// Test-only hooks for building hostile peers; never set outside tests.
var (
	testingOnlyRPKModifyClientHello         func(*clientHelloMsg)
	testingOnlyRPKModifyEncryptedExtensions func(*encryptedExtensionsMsg)
	testingOnlyRPKSkipCertificateRequest    bool
	testingOnlyRPKEmptyClientCertificate    bool
)

// ed25519SPKIPrefix is the DER SubjectPublicKeyInfo of an Ed25519 key
// (RFC 8410, Section 4) up to the 32 key bytes: SEQUENCE { SEQUENCE { OID
// 1.3.101.112 } BIT STRING }, the algorithm without parameters. It is the
// only encoding accepted, byte for byte.
var ed25519SPKIPrefix = []byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}

// curvePreferences restricts RPK connections to X25519, subject to tlskex.
func (c *Conn) curvePreferences(version uint16) []CurveID {
	if c.rpk == nil {
		return c.config.curvePreferences(version)
	}
	if kexPolicyAllowsCurve(X25519) {
		return []CurveID{X25519}
	}
	return nil
}

// rpkCheckConfig validates the connection's enabled raw public key profile
// and returns the local public key.
func (c *Conn) rpkCheckConfig() (ed25519.PublicKey, error) {
	r := c.rpk
	if r.Verify == nil {
		return nil, errors.New("tls: RawPublicKeys.Verify is required")
	}
	if r.PrivateKey == nil {
		return nil, errors.New("tls: RawPublicKeys.PrivateKey is required")
	}
	pub, ok := r.PrivateKey.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("tls: RawPublicKeys.PrivateKey is not an Ed25519 key")
	}
	if c.config.MinVersion < VersionTLS13 || (c.config.MaxVersion != 0 && c.config.MaxVersion < VersionTLS13) {
		return nil, errors.New("tls: RawPublicKeys requires MinVersion = VersionTLS13")
	}
	if c.config.EncryptedClientHelloConfigList != nil || c.config.EncryptedClientHelloKeys != nil ||
		c.config.GetEncryptedClientHelloKeys != nil {
		return nil, errors.New("tls: RawPublicKeys cannot be combined with Encrypted Client Hello")
	}
	return pub, nil
}

// rpkCertificate returns the Certificate carrying the raw public key pub of
// the local identity.
func (c *Conn) rpkCertificate(pub ed25519.PublicKey) *Certificate {
	spki := append(slices.Clone(ed25519SPKIPrefix), pub...)
	return &Certificate{Certificate: [][]byte{spki}, PrivateKey: c.rpk.PrivateKey}
}

// rpkClientHello restricts a client's hello to the profile: raw public keys
// in both directions, Ed25519 signatures only (and no
// signature_algorithms_cert), no server_name, no OCSP or SCT request.
func (m *clientHelloMsg) rpkClientHello() {
	m.clientCertTypes = []uint8{certificateTypeRawPublicKey}
	m.serverCertTypes = []uint8{certificateTypeRawPublicKey}
	m.supportedSignatureAlgorithms = []SignatureScheme{Ed25519}
	m.supportedSignatureAlgorithmsCert = nil
	m.serverName = ""
	m.ocspStapling = false
	m.scts = false
}

// rpkPeerKey extracts the peer's raw public key from its non-empty
// Certificate message and checks it: exactly one entry, the exact Ed25519
// SubjectPublicKeyInfo and the strict key checks.
func (c *Conn) rpkPeerKey(certMsg *certificateMsgTLS13) (ed25519.PublicKey, error) {
	if certMsg.ocspStapling || certMsg.scts {
		c.sendAlert(alertUnsupportedExtension)
		return nil, errors.New("tls: peer sent OCSP or SCT data that was not requested")
	}
	certs := certMsg.certificate.Certificate
	if len(certs) != 1 {
		c.sendAlert(alertBadCertificate)
		return nil, errors.New("tls: peer did not send exactly one raw public key")
	}
	spki := certs[0]
	if len(spki) != len(ed25519SPKIPrefix)+ed25519.PublicKeySize || !bytes.HasPrefix(spki, ed25519SPKIPrefix) {
		c.sendAlert(alertBadCertificate)
		return nil, errors.New("tls: peer raw public key is not an Ed25519 SubjectPublicKeyInfo")
	}
	pub := ed25519.PublicKey(slices.Clone(spki[len(ed25519SPKIPrefix):]))
	if err := rpkCheckPublicKey(pub); err != nil {
		c.sendAlert(alertBadCertificate)
		return nil, errors.New("tls: invalid peer raw public key: " + err.Error())
	}
	return pub, nil
}

// rpkCheckCertificateVerify checks the peer's CertificateVerify over
// transcript under pub before consulting the peer admission policy.
func (c *Conn) rpkCheckCertificateVerify(pub ed25519.PublicKey, certVerify *certificateVerifyMsg, context string, transcript hash.Hash) error {
	if certVerify.signatureAlgorithm != Ed25519 {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: raw public key used with a signature algorithm other than Ed25519")
	}
	if err := rpkVerifySignature(pub, signedMessage(context, transcript), certVerify.signature); err != nil {
		c.sendAlert(alertDecryptError)
		return errors.New("tls: invalid signature by the peer raw public key: " + err.Error())
	}
	if err := c.rpk.Verify(slices.Clone(pub)); err != nil {
		c.sendAlert(alertBadCertificate)
		return errors.New("tls: peer raw public key rejected: " + err.Error())
	}
	c.peerSigAlg = Ed25519
	return nil
}

// rpkCheckEncryptedExtensions requires the server to have selected raw
// public keys for both its own and the client's certificate.
func (c *Conn) rpkCheckEncryptedExtensions(ee *encryptedExtensionsMsg) error {
	if ee.serverNameAck {
		c.sendAlert(alertUnsupportedExtension)
		return errors.New("tls: server sent an unexpected server_name acknowledgment")
	}
	if !ee.hasServerCertType || ee.serverCertType != certificateTypeRawPublicKey ||
		!ee.hasClientCertType || ee.clientCertType != certificateTypeRawPublicKey {
		c.sendAlert(alertUnsupportedCertificate)
		return errors.New("tls: server did not select raw public keys in both directions")
	}
	return nil
}

// rpkReadServerCertificate replaces readServerCertificate on a client: the
// server must request the client's key, then send its own raw public key and
// a valid CertificateVerify. A failure aborts before the client has sent
// anything about its identity.
func (hs *clientHandshakeStateTLS13) rpkReadServerCertificate() error {
	c := hs.c
	if hs.usingPSK {
		c.sendAlert(alertHandshakeFailure)
		return errors.New("tls: resumption is not allowed with raw public keys")
	}

	msg, err := c.readHandshake(hs.transcript)
	if err != nil {
		return err
	}
	certReq, ok := msg.(*certificateRequestMsgTLS13)
	if !ok {
		c.sendAlert(alertHandshakeFailure)
		return errors.New("tls: server did not request the client's raw public key")
	}
	if !slices.Contains(certReq.supportedSignatureAlgorithms, Ed25519) {
		c.sendAlert(alertHandshakeFailure)
		return errors.New("tls: server does not accept Ed25519 client signatures")
	}
	hs.certReq = certReq

	msg, err = c.readHandshake(hs.transcript)
	if err != nil {
		return err
	}
	certMsg, ok := msg.(*certificateMsgTLS13)
	if !ok {
		c.sendAlert(alertUnexpectedMessage)
		return unexpectedMessageError(certMsg, msg)
	}
	pub, err := c.rpkPeerKey(certMsg)
	if err != nil {
		return err
	}

	// certificateVerifyMsg enters the transcript only after the signature
	// over the transcript before it has been checked.
	msg, err = c.readHandshake(nil)
	if err != nil {
		return err
	}
	certVerify, ok := msg.(*certificateVerifyMsg)
	if !ok {
		c.sendAlert(alertUnexpectedMessage)
		return unexpectedMessageError(certVerify, msg)
	}
	if err := c.rpkCheckCertificateVerify(pub, certVerify, serverSignatureContext, hs.transcript); err != nil {
		return err
	}
	if err := transcriptMsg(certVerify, hs.transcript); err != nil {
		return err
	}
	hs.rpkPeerKey = pub // exposed after the server Finished (readServerFinished)
	return nil
}

// rpkSendClientCertificate replaces sendClientCertificate on a client: it
// sends the client's raw public key and CertificateVerify.
func (hs *clientHandshakeStateTLS13) rpkSendClientCertificate() error {
	c := hs.c
	if hs.certReq == nil || hs.rpkPeerKey == nil {
		return c.sendAlert(alertInternalError) // rpkReadServerCertificate guarantees both
	}
	pub, err := c.rpkCheckConfig()
	if err != nil {
		c.sendAlert(alertInternalError)
		return err
	}
	certMsg := &certificateMsgTLS13{certificate: *c.rpkCertificate(pub)}
	if testingOnlyRPKEmptyClientCertificate {
		certMsg.certificate.Certificate = nil
	}
	if _, err := c.writeHandshakeRecord(certMsg, hs.transcript); err != nil {
		return err
	}
	if len(certMsg.certificate.Certificate) == 0 {
		return nil
	}

	sig, err := crypto.SignMessage(c.rpk.PrivateKey, c.config.rand(),
		signedMessage(clientSignatureContext, hs.transcript), crypto.Hash(0))
	if err != nil {
		c.sendAlert(alertInternalError)
		return errors.New("tls: failed to sign handshake: " + err.Error())
	}
	certVerify := &certificateVerifyMsg{hasSignatureAlgorithm: true, signatureAlgorithm: Ed25519, signature: sig}
	if _, err := c.writeHandshakeRecord(certVerify, hs.transcript); err != nil {
		return err
	}
	return nil
}

// rpkPickCertificate replaces pickCertificate on a server: the client must
// offer raw public keys in both directions and Ed25519 signatures.
func (hs *serverHandshakeStateTLS13) rpkPickCertificate() error {
	c := hs.c
	if hs.usingPSK {
		c.sendAlert(alertInternalError)
		return errors.New("tls: resumption is not allowed with raw public keys")
	}
	ch := hs.clientHello
	if !slices.Contains(ch.serverCertTypes, certificateTypeRawPublicKey) ||
		!slices.Contains(ch.clientCertTypes, certificateTypeRawPublicKey) {
		c.sendAlert(alertUnsupportedCertificate)
		return errors.New("tls: client did not offer raw public keys in both directions")
	}
	if !slices.Contains(ch.supportedSignatureAlgorithms, Ed25519) {
		c.sendAlert(alertHandshakeFailure)
		return errors.New("tls: client does not accept Ed25519 signatures")
	}
	pub, err := c.rpkCheckConfig()
	if err != nil {
		c.sendAlert(alertInternalError)
		return err
	}
	hs.cert = c.rpkCertificate(pub)
	hs.sigAlg = Ed25519
	return nil
}

// rpkReadClientCertificate replaces readClientCertificate on a server: the
// client must send its raw public key (an empty Certificate is answered
// with certificate_required) and a valid CertificateVerify.
func (hs *serverHandshakeStateTLS13) rpkReadClientCertificate() error {
	c := hs.c
	msg, err := c.readHandshake(hs.transcript)
	if err != nil {
		return err
	}
	certMsg, ok := msg.(*certificateMsgTLS13)
	if !ok {
		c.sendAlert(alertUnexpectedMessage)
		return unexpectedMessageError(certMsg, msg)
	}
	if len(certMsg.certificate.Certificate) == 0 {
		c.sendAlert(alertCertificateRequired)
		return errors.New("tls: client did not send a raw public key")
	}
	pub, err := c.rpkPeerKey(certMsg)
	if err != nil {
		return err
	}

	msg, err = c.readHandshake(nil)
	if err != nil {
		return err
	}
	certVerify, ok := msg.(*certificateVerifyMsg)
	if !ok {
		c.sendAlert(alertUnexpectedMessage)
		return unexpectedMessageError(certVerify, msg)
	}
	if err := c.rpkCheckCertificateVerify(pub, certVerify, clientSignatureContext, hs.transcript); err != nil {
		return err
	}
	if err := transcriptMsg(certVerify, hs.transcript); err != nil {
		return err
	}
	hs.rpkPeerKey = pub // exposed after the client Finished (readClientFinished)

	// Computes the expected client Finished (and would send tickets, which
	// the profile never does: TLS-005).
	return hs.sendSessionTickets()
}
