//go:build !linux

package node

import "net/netip"

// unstableIPv6 lists temporary or deprecated IPv6 addresses where the
// platform tells; none here, so the default route's source address and the
// interface list are taken as they are.
func unstableIPv6() map[netip.Addr]bool { return nil }

// unstableIPv6Supported: the platform tells temporary addresses apart.
const unstableIPv6Supported = false
