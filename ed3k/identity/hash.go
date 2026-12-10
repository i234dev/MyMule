package identity

import (
	"crypto/ed25519"

	"lukechampine.com/blake3"
)

// CtxNodeID is the H context string of the node ID (§6.1).
const CtxNodeID = "ed3k v1 node id"

// NodeIDSize is the length of a node ID in bytes (§6.1).
const NodeIDSize = 16

// ObfIDSize is the length of an obf_id in bytes (§4.3).
const ObfIDSize = 12

// H is Protocol.md §0's H(ctx, data) with its default 32-byte output: BLAKE3
// in derive_key mode with context string ctx and key material data. The data
// arguments are concatenated in order, so H(c, a, b) == H(c, a‖b).
func H(ctx string, data ...[]byte) [32]byte {
	var out [32]byte
	HExtended(out[:], ctx, data...)
	return out
}

// HExtended fills out with the first len(out) bytes of §0's H(ctx, data): the
// extended output of the same derive_key call, so its first 32 bytes equal
// H(ctx, data). The data arguments are concatenated in order.
func HExtended(out []byte, ctx string, data ...[]byte) {
	var material []byte
	switch len(data) {
	case 0:
	case 1:
		material = data[0]
	default:
		n := 0
		for _, d := range data {
			n += len(d)
		}
		material = make([]byte, 0, n)
		for _, d := range data {
			material = append(material, d...)
		}
	}
	blake3.DeriveKey(out, ctx, material)
}

// NodeID returns §6.1's node ID, H("ed3k v1 node id", pub)[0..16).
//
// It hashes whatever bytes it is given. A caller holding a key received from
// the network MUST first check it with ValidatePublicKey, and MUST NOT treat
// the result as an authenticated identity before the TLS handshake proved
// possession of the key (see the package documentation).
//
// A key that is not 32 bytes long gives an error wrapping ErrKeyLength.
func NodeID(pub ed25519.PublicKey) ([NodeIDSize]byte, error) {
	var id [NodeIDSize]byte
	if len(pub) != ed25519.PublicKeySize {
		return id, ErrKeyLength
	}
	h := H(CtxNodeID, pub)
	copy(id[:], h[:NodeIDSize])
	return id, nil
}

// ObfID returns §4.3's obf_id: the first 12 bytes of a node ID (of the node
// that accepted the connection).
func ObfID(nodeID [NodeIDSize]byte) [ObfIDSize]byte {
	var o [ObfIDSize]byte
	copy(o[:], nodeID[:ObfIDSize])
	return o
}
