package quic

import (
	"net"
	"sync/atomic"

	protocol "mymule/ed3k/third_party/gen/quic/internal/protocol"
	udp "mymule/ed3k/third_party/gen/quic/internal/udp"
	utils "mymule/ed3k/third_party/gen/quic/internal/utils"
)

// A sendConn allows sending using a simple Write() on a non-connected packet conn.
type sendConn interface {
	Write(b []byte, gsoSize uint16, ecn protocol.ECN) error
	WriteTo([]byte, net.Addr, udp.PacketInfo) error
	Close() error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	ChangeRemoteAddr(addr net.Addr, info udp.PacketInfo)

	capabilities() udp.Capabilities
}

type remoteAddrInfo struct {
	addr      net.Addr
	oob       []byte
	validated bool
}

type sconn struct {
	udp.Conn

	localAddr   net.Addr
	dgramWriter DatagramWriter

	remoteAddrInfo atomic.Pointer[remoteAddrInfo]

	logger utils.Logger

	// If GSO enabled, and we receive a GSO error for this remote address, GSO is disabled.
	gotGSOError bool
	// Used to catch the error sometimes returned by the first sendmsg call on Linux,
	// see https://github.com/golang/go/issues/63322.
	wroteFirstPacket bool
}

var _ sendConn = &sconn{}

func newSendConn(c udp.Conn, remote net.Addr, info udp.PacketInfo, logger utils.Logger) *sconn {
	localAddr := c.LocalAddr()
	if info.Addr.IsValid() {
		if udpAddr, ok := localAddr.(*net.UDPAddr); ok {
			addrCopy := *udpAddr
			addrCopy.IP = info.Addr.AsSlice()
			localAddr = &addrCopy
		}
	}

	oob := info.OOB()
	// increase oob slice capacity, so we can add the UDP_SEGMENT and ECN control messages without allocating
	l := len(oob)
	oob = append(oob, make([]byte, 64)...)[:l]
	sc := &sconn{
		Conn:      c,
		localAddr: localAddr,
		logger:    logger,
	}
	sc.remoteAddrInfo.Store(&remoteAddrInfo{
		addr: remote,
		oob:  oob,
	})
	return sc
}

// configureDatagramWriter is called before the send queue starts. A
// token used by QUIC does not validate the UDP binding's route.
func (c *sconn) configureDatagramWriter(config *Config) *sconn {
	if config.NewDatagramWriter != nil {
		c.dgramWriter = config.NewDatagramWriter()
	}
	return c
}

func (c *sconn) validateRemoteAddr() {
	current := c.remoteAddrInfo.Load()
	if !current.validated {
		validated := *current
		validated.validated = true
		c.remoteAddrInfo.Store(&validated)
	}
}

func (c *sconn) Write(p []byte, gsoSize uint16, ecn protocol.ECN) error {
	ai := c.remoteAddrInfo.Load()
	if c.dgramWriter != nil {
		return c.dgramWriter(p, ai.addr, ai.validated)
	}
	err := c.writePacket(p, ai.addr, ai.oob, gsoSize, ecn)
	if err != nil && udp.IsGSOError(err) {
		// disable GSO for future calls
		c.gotGSOError = true
		if c.logger.Debug() {
			c.logger.Debugf("GSO failed when sending to %s", ai.addr)
		}
		// send out the packets one by one
		for len(p) > 0 {
			l := min(len(p), int(gsoSize))
			if err := c.writePacket(p[:l], ai.addr, ai.oob, 0, ecn); err != nil {
				return err
			}
			p = p[l:]
		}
		return nil
	}
	return err
}

func (c *sconn) writePacket(p []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN) error {
	_, err := c.WritePacket(p, addr, oob, gsoSize, ecn)
	if err != nil && !c.wroteFirstPacket && udp.IsPermissionError(err) {
		_, err = c.WritePacket(p, addr, oob, gsoSize, ecn)
	}
	c.wroteFirstPacket = true
	return err
}

func (c *sconn) WriteTo(b []byte, addr net.Addr, info udp.PacketInfo) error {
	if c.dgramWriter != nil {
		// Path probes may target addresses other than the validated active path.
		return c.dgramWriter(b, addr, false)
	}
	_, err := c.WritePacket(b, addr, info.OOB(), 0, protocol.ECNUnsupported)
	return err
}

func (c *sconn) capabilities() udp.Capabilities {
	if c.dgramWriter != nil {
		return udp.Capabilities{}
	}
	capabilities := c.Capabilities()
	if capabilities.GSO {
		capabilities.GSO = !c.gotGSOError
	}
	return capabilities
}

func (c *sconn) ChangeRemoteAddr(addr net.Addr, info udp.PacketInfo) {
	c.remoteAddrInfo.Store(&remoteAddrInfo{
		addr:      addr,
		oob:       info.OOB(),
		validated: true, // Called only when switching to a validated path.
	})
}

func (c *sconn) RemoteAddr() net.Addr { return c.remoteAddrInfo.Load().addr }
func (c *sconn) LocalAddr() net.Addr  { return c.localAddr }
