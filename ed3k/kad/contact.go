// Package kad implements the ed3k routing and record rules.
package kad

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"math/bits"
	"net/netip"

	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
)

type ID = [identity.NodeIDSize]byte

// Contact is a node ID and a single address. Decoding it does not verify its identity.
type Contact struct {
	ID       ID
	Endpoint netip.AddrPort
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// RoutingID returns the address-bound routing ID of §6.3. Callers must also
// apply the address policy before using it as a Kad contact.
func RoutingID(id ID, ip netip.Addr, named bool) ID {
	ip = ip.Unmap()
	if !ip.IsValid() || (named && endpoint.Private(ip)) {
		return id
	}
	var masked [8]byte
	var n int
	if ip.Is4() {
		n = 4
		for i, mask := range [4]byte{0x03, 0x0f, 0x3f, 0xff} {
			masked[i] = ip.As4()[i] & mask
		}
	} else {
		n = 8
		for i, mask := range [8]byte{0x01, 0x03, 0x07, 0x0f, 0x1f, 0x3f, 0, 0} {
			masked[i] = ip.As16()[i] & mask
		}
	}
	masked[0] |= (id[15] & 7) << 5
	var crc [4]byte
	binary.BigEndian.PutUint32(crc[:], crc32.Checksum(masked[:n], castagnoli))
	id[0], id[1], id[2] = crc[0], crc[1], (crc[2]&0xf8)|(id[2]&7)
	return id
}

func closer(a, b, target ID) bool {
	for i := range target {
		da, db := a[i]^target[i], b[i]^target[i]
		if da != db {
			return da < db
		}
	}
	return false
}

func bucketIndex(a, b ID) int {
	for i := range a {
		if difference := a[i] ^ b[i]; difference != 0 {
			return 8*i + bits.LeadingZeros8(difference)
		}
	}
	return 128
}

// DecodeContacts decodes a compact homogeneous contact list, applying its
// wire size limit and dropping endpoints unavailable to this network.
func DecodeContacts(data []byte, ipv6, named bool) ([]Contact, error) {
	contacts, over, err := decodeAnswerContacts(data, ipv6, named)
	if err == nil && over {
		err = fmt.Errorf("ed3k kad: invalid contact list size %d", len(data))
	}
	return contacts, err
}

// decodeAnswerContacts keeps the first 16 entries of a KadAnswer family and
// reports whether more followed (§10.3: extras dropped, one failed attempt).
func decodeAnswerContacts(data []byte, ipv6, named bool) (contacts []Contact, over bool, err error) {
	stride := 22
	if ipv6 {
		stride = 34
	}
	if len(data)%stride != 0 {
		return nil, false, fmt.Errorf("ed3k kad: invalid contact list size %d", len(data))
	}
	over = len(data)/stride > 16
	data = data[:min(len(data), 16*stride)]
	for len(data) > 0 {
		ep, err := endpoint.Parse(data[16:stride])
		if err == nil && endpoint.Allowed(ep, named) {
			contacts = append(contacts, Contact{ID: ID(data[:16]), Endpoint: ep})
		}
		data = data[stride:]
	}
	return contacts, over, nil
}

func appendContact(dst []byte, c Contact) []byte {
	return endpoint.Append(append(dst, c.ID[:]...), c.Endpoint)
}

type addressGroups struct {
	host, site, block netip.Prefix
}

func groups(ip netip.Addr) addressGroups {
	host, site, block := 32, 24, 16
	if ip.Is6() {
		host, site, block = 64, 48, 32
	}
	return addressGroups{netip.PrefixFrom(ip, host).Masked(), netip.PrefixFrom(ip, site).Masked(), netip.PrefixFrom(ip, block).Masked()}
}

type diversity struct {
	host, site, block map[netip.Prefix]int
}

func (d *diversity) add(g addressGroups, site, block int) bool {
	if d.host[g.host] >= 1 || d.site[g.site] >= site || d.block[g.block] >= block {
		return false
	}
	if d.host == nil {
		d.host, d.site, d.block = make(map[netip.Prefix]int), make(map[netip.Prefix]int), make(map[netip.Prefix]int)
	}
	d.host[g.host]++
	d.site[g.site]++
	d.block[g.block]++
	return true
}
