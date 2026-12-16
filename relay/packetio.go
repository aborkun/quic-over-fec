// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"time"
)

// PacketIO is a custom application-side packet source/sink for a Client or
// Server. ReadPacket should block briefly and, when nothing arrives, return
// ErrNoPacket so the relay loop re-checks its context and reads again.
type PacketIO interface {
	ReadPacket() ([]byte, error)
	WritePacket(pkt []byte) error
	Close() error
}

// ClassedPacketIO is an optional extension of PacketIO carrying a 1-bit traffic
// class hint per outbound packet (1 = high-priority Lane H, 0 = bulk Lane B).
type ClassedPacketIO interface {
	PacketIO
	ReadPacketClass() ([]byte, uint8, error)
}

// ErrNoPacket is what a PacketIO's ReadPacket returns when nothing arrived within
// its wait.
var ErrNoPacket = errUpTimeout

// NewPacketClient creates a UDP FEC Client bound to a custom PacketIO instead
// of a local UDP socket.
func NewPacketClient(app PacketIO, servers []*net.UDPAddr, cfg Config, keepalive time.Duration) *Client {
	return &Client{app: app, servers: cloneServers(servers), cfg: cfg, keepalive: keepalive, obf: cfg.newObf()}
}

type packetIOUpstream struct{ app PacketIO }

func (u *packetIOUpstream) WriteApp(pkt []byte) error { return u.app.WritePacket(pkt) }
func (u *packetIOUpstream) ReadApp() ([]byte, error)  { return u.app.ReadPacket() }
func (u *packetIOUpstream) Close() error              { return nil }

// NewPacketServer is the server-side counterpart to NewPacketClient: it terminates
// UDP FEC sessions over conn and exchanges datagrams with a custom PacketIO.
func NewPacketServer(conn PacketWire, app PacketIO, cfg Config) *Server {
	s := NewServer(conn, nil, cfg)
	up := &packetIOUpstream{app: app}
	s.newUpstream = func(context.Context, uint32) (upConn, error) { return up, nil }
	s.single = true
	return s
}
