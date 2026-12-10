package transport

// TEMPORARY SCAFFOLD. This is the only file that touches how the peer key is
// carried in TLS. Until the TLS fork's RFC 7250 patches (TLS-002..005) land,
// it carries the Ed25519 keys in self-signed X.509 certificates so that the
// rest of the package can be built and tested; it is replaced, whole, by the
// raw-public-key version (Config.RawPublicKeys, ConnectionState.
// PeerRawPublicKey) as soon as that API exists. Nothing outside this file may
// depend on certificates.
//
// Properties the rest of the package relies on, kept by both versions:
//   - verify is called with the peer's key when its Certificate message
//     arrives, before its CertificateVerify; on the client before the
//     client's own Certificate is sent; an error aborts the handshake with a
//     TLS alert;
//   - a client key is mandatory on the server;
//   - peerRawKey returns the key only from a completed handshake's state.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"time"

	"mymule/ed3k/identity"
	tls "mymule/ed3k/third_party/gen/tls"
)

// rpkScaffold is true while this file is the X.509 stand-in.
const rpkScaffold = true

// applyRPK makes c present key and check the peer's key with verify.
func applyRPK(c *tls.Config, key *identity.NodeKey, isClient bool, verify func(ed25519.PublicKey) error) {
	c.Certificates = []tls.Certificate{scaffoldCert(key)}
	c.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) != 1 {
			return errors.New("ed3k transport: expected exactly one peer certificate")
		}
		cert, err := x509.ParseCertificate(raw[0])
		if err != nil {
			return err
		}
		pub, ok := cert.PublicKey.(ed25519.PublicKey)
		if !ok {
			return errors.New("ed3k transport: peer key is not Ed25519")
		}
		return verify(pub)
	}
	if isClient {
		c.InsecureSkipVerify = true // the key is checked by verify; no chain exists
	} else {
		c.ClientAuth = tls.RequireAnyClientCert
	}
}

// applyNoKeyClient (tests only) makes c a client that sends no key.
func applyNoKeyClient(c *tls.Config) {
	c.InsecureSkipVerify = true
}

// peerRawKey returns the peer's key from a completed handshake, or nil.
func peerRawKey(cs *tls.ConnectionState) ed25519.PublicKey {
	if !cs.HandshakeComplete || len(cs.PeerCertificates) != 1 {
		return nil
	}
	pub, _ := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	return pub
}

// CertTypes reports the negotiated server and client certificate types of a
// completed handshake ("rpk" or "x509"), and whether they were inferred
// rather than read from the TLS stack.
func CertTypes(cs tls.ConnectionState) (server, client string, inferred bool) {
	return "x509", "x509", true
}

func scaffoldCert(key *identity.NodeKey) tls.Certificate {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(1<<33, 0),
	}
	priv := key.Signer()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}
