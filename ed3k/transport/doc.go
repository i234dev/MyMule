// Package transport is ed3k's QUIC binding (Protocol.md §4.1) without the
// quic-obfs datagram layer: QUIC version 1 with TLS 1.3, ALPN "ed3k/1", key
// exchange X25519 only, and mutual authentication with RFC 7250 raw Ed25519
// public keys. Obfuscation (§4.3 to §4.5) is phase 2; it will sit between the
// UDP socket and this package, which is why NewTransport and Listen take a
// net.PacketConn.
//
// # Identity
//
// A Conn tells the peer's public key and node ID (§6.1) only once the TLS
// handshake has verified the peer's CertificateVerify and Finished: a server
// hands a connection out of Accept after its handshake completed, a client
// gets it from Dial after its handshake completed (ed3k/CONTRACT.md, rule 9).
// Nothing about a peer key is reported earlier, not even to callbacks.
//
// A dialler names the node ID it expects. The server's key is checked against
// it when the server's Certificate arrives, before the client sends its own
// key: a mismatch aborts the handshake inside TLS (alert bad_certificate), so
// an unexpected peer never learns who dialled it (§4.1, CONTRACT rule 4). No
// WRONG_PEER or NO_KEY application close is sent where TLS already aborted.
//
// A TLS 1.3 client completes its handshake before the server has checked the
// client's key: a Conn returned by Dial can still be closed by the server
// right afterwards (for example with a TLS alert, or DENIED/BUSY later).
//
// # QUIC parameters (§4.1)
//
// See newQUICConfig. Two deliberate departures, both for this phase only:
//
//   - No keepalive. §4.1 wants a PING every 20 s only while something needs
//     the connection kept (an open file stream, a relay reservation);
//     quic-go's KeepAlivePeriod pings unconditionally (and is clamped to half
//     the idle timeout). Selective keepalive comes with the layers that know
//     when it is needed.
//   - Path MTU discovery off and an initial packet size of 1200 bytes, the
//     QUIC minimum, so that the quic-obfs framing of phase 2 has headroom
//     inside the path MTU without changing this package's behaviour.
//
// 0-RTT, session tickets and resumption are off: §4.1 allows 0-RTT only with
// the peer key kept alongside the ticket, which is not implemented.
//
// Untrusted input parsed by this package: none of its own. Packets are parsed
// by quic-go and TLS messages by the crypto/tls fork; peer keys are judged
// only by identity.ValidatePublicKey.
package transport
