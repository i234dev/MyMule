package quic

import (
	"net"
	"testing"

	protocol "mymule/ed3k/third_party/gen/quic/internal/protocol"
)

func TestDatagramWriterStartsUnvalidated(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4662}
	sc := &sconn{}
	sc.remoteAddrInfo.Store(&remoteAddrInfo{addr: addr})
	var seen []bool
	sc.configureDatagramWriter(&Config{
		NewDatagramWriter: func() DatagramWriter {
			return func(_ []byte, _ net.Addr, validated bool) error {
				seen = append(seen, validated)
				return nil
			}
		},
	})
	if err := sc.Write([]byte{1}, 0, protocol.ECNUnsupported); err != nil {
		t.Fatal(err)
	}
	sc.validateRemoteAddr()
	if err := sc.Write([]byte{1}, 0, protocol.ECNUnsupported); err != nil {
		t.Fatal(err)
	}
	if seen[0] || !seen[1] {
		t.Fatalf("wire validation flags = %v, want [false true]", seen)
	}
}

func TestDatagramCreditBelongsToUnvalidatedServerRoutes(t *testing.T) {
	active := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4662}
	candidate := &net.UDPAddr{IP: active.IP, Port: 4663}
	sc := &sconn{}
	sc.remoteAddrInfo.Store(&remoteAddrInfo{addr: active, validated: true})
	conn := &Conn{conn: sc}
	var bytes int
	p := receivedPacket{remoteAddr: active, wireSize: 1232, wireToServer: true,
		wireCredit: func(_ net.Addr, n int) { bytes += n }}
	conn.creditIncomingDatagram(p)
	if bytes != 0 {
		t.Fatalf("validated route accumulated %d bytes", bytes)
	}
	p.remoteAddr = candidate
	conn.creditIncomingDatagram(p)
	if bytes != p.wireSize {
		t.Fatalf("candidate route got %d bytes", bytes)
	}
	p.wireToServer = false
	conn.creditIncomingDatagram(p)
	if bytes != p.wireSize {
		t.Fatalf("return traffic changed server credit to %d bytes", bytes)
	}
}

func TestDatagramRoleMismatchDropsBeforeQUIC(t *testing.T) {
	for _, perspective := range []protocol.Perspective{protocol.PerspectiveClient, protocol.PerspectiveServer} {
		c := &Conn{perspective: perspective}
		p := receivedPacket{
			wireToServer: perspective == protocol.PerspectiveClient,
			wireSize:     1232,
			wireCredit:   func(net.Addr, int) { t.Error("a mismatched role was credited") },
		}
		if accepted, err := c.handleOnePacket(p, 0, activePathID); accepted || err != nil {
			t.Fatalf("mismatched role: accepted=%v, error=%v", accepted, err)
		}
	}
}
