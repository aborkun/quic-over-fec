// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package relay

import "net"

// udpSocketBuffer is the SO_RCVBUF/SO_SNDBUF we request on every wire UDP socket;
// see the Linux build for why a high-BDP path needs far more than the OS default.
const udpSocketBuffer = 8 << 20 // 8 MiB

// setUDPBuffers enlarges a wire socket's send/receive buffers. Off Linux there is
// no privileged override, so this is the OS-capped best effort (Windows honours
// large UDP buffers without a low default cap).
func setUDPBuffers(c *net.UDPConn) {
	_ = c.SetReadBuffer(udpSocketBuffer)
	_ = c.SetWriteBuffer(udpSocketBuffer)
}

// ListenUDP opens a UDP socket on addr. SO_REUSEPORT multi-worker receive is
// Linux-only, so reusePort is ignored here (the relay runs single-worker).
func ListenUDP(addr string, _ bool) (*net.UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	setUDPBuffers(c)
	return c, nil
}

// reusePortConns returns just the base socket; SO_REUSEPORT is Linux-only.
func reusePortConns(base PacketWire, _ int) []PacketWire {
	return []PacketWire{base}
}
