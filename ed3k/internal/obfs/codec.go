// Package obfs implements the ed3k UDP binding. An unmasked datagram carries
// no proof of identity. QUIC authenticates and validates its packets.
package obfs

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"

	"lukechampine.com/blake3"
	"mymule/ed3k/identity"
)

const (
	saltSize     = 8
	headerSize   = 5
	overhead     = saltSize + headerSize
	maxPadding   = 63
	dataMaskSize = 64
	maxQUICSize  = 1500
	maxWireSize  = maxQUICSize + overhead + maxPadding + 2
	toAcceptor   = 0
	fromAcceptor = 1

	// InitialWireLimit is the UDP payload at the IPv6 minimum MTU.
	InitialWireLimit = 1232
)

var magic = [4]byte{'e', '3', 'k', 1}

type kind byte

const (
	data kind = iota
	handshake
	fragment
	probe
)

type codec struct {
	netID []byte
}

func newCodec(networkName string) (codec, error) {
	if len(networkName) > 32 {
		return codec{}, errors.New("ed3k: network name exceeds 32 bytes")
	}
	if networkName == "" {
		return codec{}, nil
	}
	id := identity.H("ed3k v1 net", []byte(networkName))
	return codec{netID: id[:16:16]}, nil
}

func (c codec) key(id [identity.ObfIDSize]byte, direction byte, salt [saltSize]byte) [32]byte {
	if keyHook != nil {
		keyHook()
	}
	var material [16 + identity.ObfIDSize + 1 + saltSize]byte
	n := copy(material[:], c.netID)
	n += copy(material[n:], id[:])
	material[n] = direction
	n++
	n += copy(material[n:], salt[:])
	return identity.H("ed3k v1 obfs", material[:n])
}

func excludedSaltPrefix(b byte) bool {
	switch b {
	case 0xe3, 0xe4, 0xe5, 0xc5, 0xd4, 0xa3, 0xb2:
		return true
	}
	return false
}

func randomSalt() [saltSize]byte {
	var salt [saltSize]byte
	for {
		rand.Read(salt[:])
		if !excludedSaltPrefix(salt[0]) {
			return salt
		}
	}
}

// seal appends the wire datagram. Callers supply independently randomized
// salts and padding, and have already checked the path's payload limit.
func (c codec) seal(dst []byte, id [identity.ObfIDSize]byte, direction byte, salt [saltSize]byte, k kind, padding, body []byte) []byte {
	start := len(dst) + saltSize
	dst = append(dst, salt[:]...)
	dst = append(dst, magic[:]...)
	dst = append(dst, byte(k)<<6|byte(len(padding)))
	dst = append(dst, padding...)
	dst = append(dst, body...)

	key := c.key(id, direction, salt)
	var mask [maxWireSize - saltSize]byte
	size := maskedLen(k, len(dst)-start, len(padding))
	blake3.New(32, key[:]).XOF().Read(mask[:size])
	subtle.XORBytes(dst[start:], dst[start:start+size], mask[:size])
	return dst
}

func maskedLen(k kind, payloadSize, paddingSize int) int {
	if k == data {
		return min(payloadSize, headerSize+paddingSize+dataMaskSize)
	}
	return payloadSize
}

// open verifies the format before allocating the body. The result owns its
// memory so that it can outlive the socket's receive buffer.
func (c codec) open(packet []byte, id [identity.ObfIDSize]byte, direction byte) (kind, []byte, bool) {
	k, body, _, ok := c.unmask(packet, id, direction)
	return k, body, ok
}

// keyHook, when set by a test, observes each per-datagram key derivation.
var keyHook func()

// unmask is open that also reports whether magic matched with this key,
// even when later checks fail (the datagram then still belongs to ed3k on a
// shared socket, as matchesMagic says), deriving the key only once.
func (c codec) unmask(packet []byte, id [identity.ObfIDSize]byte, direction byte) (k kind, body []byte, magicOK, ok bool) {
	if len(packet) < overhead || len(packet) > maxWireSize {
		return 0, nil, false, false
	}
	key := c.key(id, direction, [saltSize]byte(packet[:saltSize]))
	xof := blake3.New(32, key[:]).XOF()
	var header [headerSize]byte
	xof.Read(header[:])
	subtle.XORBytes(header[:], header[:], packet[saltSize:overhead])
	if [4]byte(header[:4]) != magic {
		return 0, nil, false, false
	}
	k = kind(header[4] >> 6)
	if direction == fromAcceptor && k == probe {
		return 0, nil, false, false // falls through to step 2 (§4.5)
	}
	pad := int(header[4] & maxPadding)
	bodyStart := overhead + pad
	if bodyStart > len(packet) {
		return 0, nil, true, false
	}
	bodySize := len(packet) - bodyStart
	switch k {
	case data, handshake:
		if bodySize == 0 || bodySize > maxQUICSize {
			return 0, nil, true, false
		}
	case fragment:
		if bodySize < 2 || bodySize > 2+maxQUICSize {
			return 0, nil, true, false
		}
	case probe:
		if bodySize != 8 {
			return 0, nil, true, false
		}
	}
	var mask [maxWireSize - overhead]byte
	n := maskedLen(k, len(packet)-saltSize, pad) - headerSize
	xof.Read(mask[:n])
	body = append([]byte(nil), packet[bodyStart:]...)
	subtle.XORBytes(body, body[:n-pad], mask[pad:n])
	if (k == data || k == handshake) && (body[0]&0x80 != 0) != (k == handshake) {
		return 0, nil, true, false
	}
	if k == fragment && (body[1]&15 < 2 || body[1]>>4 >= body[1]&15) {
		return 0, nil, true, false
	}
	return k, body, true, true
}

// matchesMagic keeps malformed ed3k payloads with this binding on a shared
// socket, even when later checks in open fail.
func (c codec) matchesMagic(packet []byte, id [identity.ObfIDSize]byte, dir byte) bool {
	if len(packet) < overhead {
		return false
	}
	key := c.key(id, dir, [saltSize]byte(packet[:saltSize]))
	var hdr [headerSize]byte
	blake3.New(32, key[:]).XOF().Read(hdr[:])
	subtle.XORBytes(hdr[:], hdr[:], packet[saltSize:overhead])
	return [4]byte(hdr[:4]) == magic && (dir != fromAcceptor || kind(hdr[4]>>6) != probe)
}
