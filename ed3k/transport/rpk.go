package transport

// The only file that knows how the peer key travels in TLS: the RFC 7250
// raw public key profile of the crypto/tls fork (patches TLS-002..005,
// tls.RawPublicKeyConfig). Properties the rest of the package relies on, all
// guaranteed by the fork (gen/tls/rpk.go):
//   - verify is called with the peer's key when its Certificate message
//     arrives, after the fork's strict Ed25519 key checks and before the
//     peer's CertificateVerify; on a client before the client's own
//     Certificate is sent; an error aborts the handshake with bad_certificate;
//   - a client key is mandatory (an empty client Certificate is answered with
//     certificate_required), X.509 is never sent or accepted, a client sends
//     no server_name, and there is no resumption and no 0-RTT;
//   - ConnectionState.PeerRawPublicKey is set only after the peer's
//     CertificateVerify and Finished have both been verified.

import (
	"crypto/ed25519"

	"mymule/ed3k/identity"
	tls "mymule/ed3k/third_party/gen/tls"
)

// applyRPK makes c present key and check the peer's key with verify.
func applyRPK(c *tls.Config, key *identity.NodeKey, verify func(ed25519.PublicKey) error) {
	c.RawPublicKeys = &tls.RawPublicKeyConfig{
		PrivateKey: key.Signer(),
		Verify:     verify,
	}
}

// peerRawKey returns the peer's key from a completed handshake, or nil.
func peerRawKey(cs *tls.ConnectionState) ed25519.PublicKey {
	if !cs.HandshakeComplete {
		return nil
	}
	return cs.PeerRawPublicKey
}

// CertTypes reports the server and client certificate types of a completed
// handshake: "rpk" when the peer's raw public key was authenticated and no
// certificate chain was received, otherwise "". The fork does not expose
// the negotiated certificate_type extensions,
// so the result is always inferred (it requires both types to be raw public
// keys, so one authenticated raw key implies both directions).
func CertTypes(cs tls.ConnectionState) (server, client string, inferred bool) {
	if cs.HandshakeComplete && cs.PeerRawPublicKey != nil && len(cs.PeerCertificates) == 0 {
		return "rpk", "rpk", true
	}
	return "", "", true
}
