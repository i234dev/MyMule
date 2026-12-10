// Package identity holds the ed3k node identity: the hash function H of
// Protocol.md §0, the node ID (§6.1) and obf_id (§4.3) derived from an Ed25519
// public key, the strict Ed25519 public-key and signature rules of §4.1, §6.4
// and §10.7, and the local node's long-lived key pair.
//
// # Single point of decision
//
// ValidatePublicKey, ValidateKeyForX25519 and VerifyStrict are the only place
// where ed3k decides whether an Ed25519 public key or signature is valid. Every
// other part of ed3k (the TLS raw-public-key handshake and its
// CertificateVerify, signed Kad records, key conversion) MUST call these
// functions and MUST NOT call crypto/ed25519.Verify, or decode points, on its
// own: crypto/ed25519.Verify alone accepts small-order R and A and a
// non-canonical A, which §10.7 forbids, so nodes using it directly would
// disagree about validity.
//
// # A key is not an identity
//
// A public key that passes ValidatePublicKey, and the node ID computed from
// it, is only a claim. A peer's identity is authenticated only after the TLS
// 1.3 handshake has proved possession of the matching private key: the peer's
// CertificateVerify has been verified (with VerifyStrict) and its Finished
// message has been verified. Nothing derived from a peer key may be treated as
// authenticated, or handed to the rest of MyMule, before both have happened
// (ed3k/CONTRACT.md, rule 9).
//
// # Dependencies
//
// H uses lukechampine.com/blake3 (BLAKE3 derive_key mode); point decoding and
// curve arithmetic use filippo.io/edwards25519; the signature equation is
// checked by crypto/ed25519. This package implements no cryptographic
// primitive itself. Versions and checksums are pinned in ed3k/UPSTREAM.lock.
package identity
