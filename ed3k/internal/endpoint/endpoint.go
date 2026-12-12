// Package endpoint implements the shared compact endpoint format and address policy.
package endpoint

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
)

var ErrEndpoint = errors.New("ed3k: invalid compact endpoint")

// Parse decodes an IPv4 or IPv6 wire endpoint, including its nonzero port.
func Parse(data []byte) (netip.AddrPort, error) {
	if len(data) != 6 && len(data) != 18 {
		return netip.AddrPort{}, ErrEndpoint
	}
	ip, _ := netip.AddrFromSlice(data[:len(data)-2])
	port := binary.BigEndian.Uint16(data[len(data)-2:])
	if ip.Is4In6() || (ip.Is6() && ip.IsLinkLocalUnicast()) || port == 0 {
		return netip.AddrPort{}, ErrEndpoint
	}
	return netip.AddrPortFrom(ip, port), nil
}

// Append encodes an endpoint previously checked by Parse or Allowed.
func Append(dst []byte, ep netip.AddrPort) []byte {
	return binary.BigEndian.AppendUint16(append(dst, ep.Addr().AsSlice()...), ep.Port())
}

// UDP returns a socket address with IPv4-mapped addresses converted to IPv4.
func UDP(addr net.Addr) (netip.AddrPort, error) {
	udp, ok := addr.(*net.UDPAddr)
	if !ok || udp == nil || udp.Port < 1 || udp.Port > 65535 {
		return netip.AddrPort{}, ErrEndpoint
	}
	ip, ok := netip.AddrFromSlice(udp.IP)
	if !ok {
		return netip.AddrPort{}, ErrEndpoint
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(udp.Port)), nil
}

var publicV6 = netip.MustParsePrefix("2000::/3")

var nonPublic = prefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"192.88.99.0/24", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"2001::/32", "2001:2::/48", "2001:10::/28", "2001:20::/28", "2001:30::/28",
	"2002::/16", "2001:db8::/32", "3fff::/20",
)

// Private implements the private-address list in §8.2 (8).
func Private(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

// Allowed checks whether a compact endpoint is eligible to become a Kad
// contact in the selected network (§8.2).
func Allowed(ep netip.AddrPort, named bool) bool {
	ip := ep.Addr()
	if !ep.IsValid() || ep.Port() == 0 || ip.Is4In6() || ip.Zone() != "" ||
		(ip.Is6() && ip.IsLinkLocalUnicast()) {
		return false
	}
	if named && Private(ip) {
		return true
	}
	if ip.Is6() && !publicV6.Contains(ip) {
		return false
	}
	for _, prefix := range nonPublic {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func prefixes(values ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(values))
	for i, value := range values {
		out[i] = netip.MustParsePrefix(value)
	}
	return out
}
