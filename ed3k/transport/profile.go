package transport

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"mymule/ed3k/identity"
	quic "mymule/ed3k/third_party/gen/quic"
	tls "mymule/ed3k/third_party/gen/tls"
)

// ALPN is the only application protocol of an ed3k connection (§4.1).
const ALPN = "ed3k/1"

// Values of §4.1 (all marked "initial" in the spec).
const (
	// IdleTimeout is the max_idle_timeout both sides send.
	IdleTimeout = 30 * time.Second
	// MaxPeerExchanges is how many bidirectional streams (exchanges) the
	// peer may have open at once (initial_max_streams_bidi).
	MaxPeerExchanges = 64
	// initialPacketSize is the QUIC minimum; see the package documentation.
	initialPacketSize = 1200
)

var (
	// ErrWrongPeer: the server's node ID is not the one the dialler expected.
	// The handshake was aborted inside TLS (bad_certificate) before the
	// dialler sent its own key.
	ErrWrongPeer = errors.New("ed3k transport: peer's node ID is not the expected one")
	// ErrNoPeerKey: a completed handshake carried no usable peer key. The
	// RPK profile of the TLS fork makes this unreachable; it is checked
	// anyway.
	ErrNoPeerKey = errors.New("ed3k transport: handshake carried no peer key")
)

// newQUICConfig returns the QUIC parameters of §4.1 (see the package
// documentation for keepalive and packet size).
func newQUICConfig() *quic.Config {
	return &quic.Config{
		Versions:       []quic.Version{quic.Version1},
		MaxIdleTimeout: IdleTimeout,
		// KeepAlivePeriod 0: no keepalive in this phase.
		MaxIncomingStreams: MaxPeerExchanges,
		// -1, not 0: quic-go reads 0 as "default" (100). Exchanges are
		// bidirectional streams only (§4.1).
		MaxIncomingUniStreams:   -1,
		Allow0RTT:               false,
		EnableDatagrams:         false,
		DisablePathMTUDiscovery: true,
		InitialPacketSize:       initialPacketSize,
	}
}

// baseTLSConfig is the part of the TLS profile that does not depend on the
// key type: TLS 1.3 only, X25519 only, ALPN ed3k/1, no tickets, no session
// cache (so no resumption and no 0-RTT).
func baseTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519},
		NextProtos:             []string{ALPN},
		SessionTicketsDisabled: true,
		ClientSessionCache:     nil,
	}
}

// Test hooks (tests only): change the QUIC or TLS configuration of every
// new listener and dial, to observe or to break the profile on purpose.
var (
	testHookQUICConfig func(isClient bool, c *quic.Config)
	testHookTLSConfig  func(isClient bool, c *tls.Config)
)

func quicConfigFor(isClient bool) *quic.Config {
	c := newQUICConfig()
	if h := testHookQUICConfig; h != nil {
		h(isClient, c)
	}
	return c
}

func tlsConfigHook(isClient bool, c *tls.Config) *tls.Config {
	if h := testHookTLSConfig; h != nil {
		h(isClient, c)
	}
	return c
}

// testHookPeerKeySeen, if set (tests only), is called with every peer key
// the TLS layer hands to our check, on both sides, before anything is
// decided. It is how tests observe that a server never received a client key.
var testHookPeerKeySeen func(isClient bool, pub ed25519.PublicKey)

// checkPeerKey is the TLS-time check of a peer's raw key, called after its
// CertificateVerify has been verified: the
// strict Ed25519 rules (§4.1, §10.7) and, for a dialler, the expected node ID.
// The key is not authenticated yet and nothing about it leaves this function.
func checkPeerKey(isClient bool, pub ed25519.PublicKey, expected *[identity.NodeIDSize]byte) error {
	if h := testHookPeerKeySeen; h != nil {
		h(isClient, pub)
	}
	if err := identity.ValidatePublicKey(pub); err != nil {
		return fmt.Errorf("ed3k transport: peer key: %w", err)
	}
	if expected != nil {
		id, err := identity.NodeID(pub)
		if err != nil || id != *expected {
			return ErrWrongPeer
		}
	}
	return nil
}

// ServerTLSConfig returns the TLS configuration of an accepting node: the
// §4.1 profile with key as our raw public key and a client key required.
// The transport uses it for QUIC; the interop peer uses it over TCP.
func ServerTLSConfig(key *identity.NodeKey) *tls.Config {
	c := baseTLSConfig()
	applyRPK(c, key, func(pub ed25519.PublicKey) error {
		return checkPeerKey(false, pub, nil)
	})
	return c
}

// ClientTLSConfig returns the TLS configuration of a dialler that expects
// the server to have node ID expected (§4.1): a different key aborts the
// handshake with bad_certificate before our key is sent.
func ClientTLSConfig(key *identity.NodeKey, expected [identity.NodeIDSize]byte) *tls.Config {
	return clientTLSConfig(key, expected, nil)
}

// clientTLSConfig is ClientTLSConfig; wrongPeer, if not nil, is set when the
// server's key was refused for its node ID. The TLS fork reports a Verify
// failure as text only, so this is how Dial tells ErrWrongPeer apart.
func clientTLSConfig(key *identity.NodeKey, expected [identity.NodeIDSize]byte, wrongPeer *atomic.Bool) *tls.Config {
	c := baseTLSConfig()
	applyRPK(c, key, func(pub ed25519.PublicKey) error {
		err := checkPeerKey(true, pub, &expected)
		if errors.Is(err, ErrWrongPeer) && wrongPeer != nil {
			wrongPeer.Store(true)
		}
		return err
	})
	return c
}

// hintTLSConfig is clientTLSConfig for a peer known by its obf_id only.
func hintTLSConfig(key *identity.NodeKey, obf [identity.ObfIDSize]byte, wrongPeer *atomic.Bool) *tls.Config {
	c := baseTLSConfig()
	applyRPK(c, key, func(pub ed25519.PublicKey) error {
		if err := checkPeerKey(true, pub, nil); err != nil {
			return err
		}
		if id, err := identity.NodeID(pub); err != nil || identity.ObfID(id) != obf {
			wrongPeer.Store(true)
			return ErrWrongPeer
		}
		return nil
	})
	return c
}

// PeerIdentity returns the peer's public key and node ID from the state of a
// completed handshake. It refuses a state whose handshake has not completed
// (rule 9) and re-applies the strict key check.
func PeerIdentity(cs tls.ConnectionState) (ed25519.PublicKey, [identity.NodeIDSize]byte, error) {
	var id [identity.NodeIDSize]byte
	if !cs.HandshakeComplete {
		return nil, id, errors.New("ed3k transport: handshake not complete")
	}
	pub := peerRawKey(&cs)
	if pub == nil {
		return nil, id, ErrNoPeerKey
	}
	if err := identity.ValidatePublicKey(pub); err != nil {
		return nil, id, fmt.Errorf("ed3k transport: peer key: %w", err)
	}
	pub = append(ed25519.PublicKey(nil), pub...)
	id, err := identity.NodeID(pub)
	if err != nil {
		return nil, id, err
	}
	return pub, id, nil
}
