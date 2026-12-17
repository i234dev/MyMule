// Package transport implements ed3k's UDP binding (§§4.1, 4.3–4.6).
// NewTransport uses the datagram framing and authenticated QUIC v1 by
// default. QUIC uses TLS 1.3, ALPN "ed3k/1", X25519 and mutual authentication
// with RFC 7250 raw Ed25519 public keys. The ed3k_interop build tag exposes
// the standalone §4.1 test profile for independent implementations.
//
// # Identity and admission
//
// A Conn exposes the peer's public key and node ID only after TLS verifies
// CertificateVerify and Finished. The listener applies the inbound
// connection budget before Accept can return the connection.
//
// The node ID passed to Dial selects the UDP binding as well as the expected
// TLS key. If the destination cannot decode the binding, the dial times out.
// A peer that completes decoding with the wrong TLS identity is refused with
// bad_certificate before the dialler sends its own key.
//
// A TLS client can finish before the server admits it. Dial may return a
// connection that subsequently closes with DENIED or BUSY. A node banned
// for exceeding its handshake budget also loses its established connections.
// The ban table is bounded and held in memory. Restarting clears it. Expiry
// uses the process clock and can be delayed across system suspension. Host
// budgets group link-local addresses without interface zones until LAN
// discovery supplies the authenticated local-network context.
//
// # Paths
//
// Before QUIC validates an address, the datagram writer bounds UDP output to
// three times the bytes received, including framing, padding and fragments.
// QUIC address tokens do not exempt a route from this budget. Incoming
// packets on the validated route no longer add credit.
// A new peer address in the same family is validated independently. This
// binding handles peer rebinding on the UDP socket used by NewTransport.
//
// QUIC starts at 1,200 bytes. The socket uses a conservative 1,232-byte UDP
// payload limit and reserves framing space when padding. PMTU discovery
// stays disabled. With a 1,200-byte QUIC ceiling no PING can exceed the
// datagrams, so §4.4 lets full file-data datagrams act as the probes of the
// 1,213-byte path check: QUIC loss detection and the idle timeout end a path
// dropping them, and no separate check runs. That holds only while PMTU
// discovery stays off; enabling it requires implementing the padded-PING
// check of §4.4 (hold back file data until a datagram of at least 1,213
// bytes is acknowledged, close after 3 lost probes) first (review T9).
//
// Resumption, 0-RTT and selective keepalive stay disabled. PROBE datagrams
// are consumed at the UDP boundary and handed to the NAT code.
//
// # Known limits
//
// These are permitted by the specification and recorded here (review T7):
//
//   - No replay cache of salts on HANDSHAKE and FRAGMENT datagrams (a MAY of
//     §4.4). QUIC drops replayed packets of an existing connection; a
//     replayed Initial costs one handshake attempt.
//   - Congestion control is quic-go's (NewReno-like); there is no BBR.
//   - Private addresses are exempt from the host-address row and address
//     bans only in a named network. The other case of §4.6, a peer found in
//     the local network, needs LAN discovery, which is not built.
//   - An address ban drops the address's new flows at the UDP binding,
//     silently, before QUIC (§4.6); connections already open stay.
package transport
