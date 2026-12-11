//go:build ed3k_interop

package transport

import (
	"net"

	"mymule/ed3k/identity"
)

// NewInteropTransport exposes the plain QUIC and RPK profile only in the
// dedicated interop build.
func NewInteropTransport(pc net.PacketConn, key *identity.NodeKey, cfg Config) (*Transport, error) {
	return newTransport(pc, key, cfg, true)
}
