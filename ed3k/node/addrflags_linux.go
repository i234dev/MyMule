//go:build linux

package node

import (
	"encoding/binary"
	"net/netip"
	"syscall"
)

const (
	ifaFlags         = 8    // IFA_FLAGS: the 32-bit flags attribute
	ifaFTemporary    = 0x01 // IFA_F_TEMPORARY: a privacy address (RFC 8981)
	ifaFDeprecated   = 0x20 // IFA_F_DEPRECATED: preferred lifetime ended
	ifaddrmsgFlagsAt = 2    // struct ifaddrmsg: family, prefixlen, flags, scope, index
)

// unstableIPv6 lists the host's IPv6 addresses that are temporary or
// deprecated, from the kernel's address list (rtnetlink RTM_GETADDR).
// Nil when it cannot be read.
func unstableIPv6() map[netip.Addr]bool {
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETADDR, syscall.AF_INET6)
	if err != nil {
		return nil
	}
	messages, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil
	}
	out := make(map[netip.Addr]bool)
	for i := range messages {
		m := &messages[i]
		if m.Header.Type != syscall.RTM_NEWADDR || len(m.Data) < syscall.SizeofIfAddrmsg {
			continue
		}
		flags := uint32(m.Data[ifaddrmsgFlagsAt])
		attrs, err := syscall.ParseNetlinkRouteAttr(m)
		if err != nil {
			continue
		}
		var addr netip.Addr
		for _, a := range attrs {
			switch a.Attr.Type {
			case syscall.IFA_ADDRESS:
				if len(a.Value) == 16 {
					addr = netip.AddrFrom16([16]byte(a.Value))
				}
			case ifaFlags:
				if len(a.Value) >= 4 {
					flags = binary.NativeEndian.Uint32(a.Value)
				}
			}
		}
		if addr.IsValid() && flags&(ifaFTemporary|ifaFDeprecated) != 0 {
			out[addr] = true
		}
	}
	return out
}

// unstableIPv6Supported: the platform tells temporary addresses apart.
const unstableIPv6Supported = true
