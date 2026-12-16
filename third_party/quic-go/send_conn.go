package quic

import (
	"net"
	"sync/atomic"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/udp"
	"github.com/quic-go/quic-go/internal/utils"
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
	addr net.Addr
	oob  []byte
}

type sconn struct {
	udp.Conn

	localAddr net.Addr

	remoteAddrInfo atomic.Pointer[remoteAddrInfo]

	logger utils.Logger

	// If GSO enabled, and we receive a GSO error for this remote address, GSO is disabled.
	gotGSOError atomic.Bool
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

type classedUDPConn interface {
	WritePacketWithClass(b []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN, class uint8) (int, error)
}

type classedBatchUDPConn interface {
	WritePacketBatchWithClass(ps [][]byte, addr net.Addr, oob []byte, ecn protocol.ECN, class uint8) error
}

func (c *sconn) WriteWithClass(p []byte, gsoSize uint16, ecn protocol.ECN, class uint8) error {
	if cc, ok := c.Conn.(classedUDPConn); ok && gsoSize == 0 {
		ai := c.remoteAddrInfo.Load()
		_, err := cc.WritePacketWithClass(p, ai.addr, ai.oob, 0, ecn, class)
		if err != nil && !c.wroteFirstPacket && udp.IsPermissionError(err) {
			_, err = cc.WritePacketWithClass(p, ai.addr, ai.oob, 0, ecn, class)
		}
		c.wroteFirstPacket = true
		return err
	}
	return c.Write(p, gsoSize, ecn)
}

func (c *sconn) WriteBatchWithClass(ps [][]byte, ecn protocol.ECN, class uint8) error {
	if len(ps) == 0 {
		return nil
	}
	if len(ps) == 1 {
		return c.WriteWithClass(ps[0], 0, ecn, class)
	}
	if cb, ok := c.Conn.(classedBatchUDPConn); ok {
		ai := c.remoteAddrInfo.Load()
		err := cb.WritePacketBatchWithClass(ps, ai.addr, ai.oob, ecn, class)
		if err != nil && !c.wroteFirstPacket && udp.IsPermissionError(err) {
			err = cb.WritePacketBatchWithClass(ps, ai.addr, ai.oob, ecn, class)
		}
		c.wroteFirstPacket = true
		return err
	}
	for _, p := range ps {
		if err := c.WriteWithClass(p, 0, ecn, class); err != nil {
			return err
		}
	}
	return nil
}

func (c *sconn) Write(p []byte, gsoSize uint16, ecn protocol.ECN) error {
	ai := c.remoteAddrInfo.Load()
	err := c.writePacket(p, ai.addr, ai.oob, gsoSize, ecn)
	if err != nil && gsoSize > 0 && udp.IsGSOError(err) {
		// disable GSO for future calls
		c.gotGSOError.Store(true)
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
	_, err := c.WritePacket(b, addr, info.OOB(), 0, protocol.ECNUnsupported)
	return err
}

func (c *sconn) capabilities() udp.Capabilities {
	capabilities := c.Capabilities()
	if capabilities.GSO {
		capabilities.GSO = !c.gotGSOError.Load()
	}
	return capabilities
}

func (c *sconn) ChangeRemoteAddr(addr net.Addr, info udp.PacketInfo) {
	oob := info.OOB()
	l := len(oob)
	oob = append(oob, make([]byte, 64)...)[:l]
	c.remoteAddrInfo.Store(&remoteAddrInfo{
		addr: addr,
		oob:  oob,
	})
}

func (c *sconn) RemoteAddr() net.Addr { return c.remoteAddrInfo.Load().addr }
func (c *sconn) LocalAddr() net.Addr  { return c.localAddr }
