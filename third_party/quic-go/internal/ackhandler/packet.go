package ackhandler

import (
	"sync"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

type packetWithPacketNumber struct {
	PacketNumber protocol.PacketNumber
	*packet
}

// A Packet is a packet
type packet struct {
	SendTime        monotime.Time
	StreamFrames    []StreamFrame
	Frames          []Frame
	LargestAcked    protocol.PacketNumber // InvalidPacketNumber if the packet doesn't contain an ACK
	Length          protocol.ByteCount
	EncryptionLevel protocol.EncryptionLevel

	IsPathMTUProbePacket bool // We don't report the loss of Path MTU probe packets to the congestion controller.

	includedInBytesInFlight bool
	isPathProbePacket       bool

	// Inline backing storage for the common <=2-frame packet case so SentPacket
	// avoids per-packet slice heap allocations when packetPacker reuses scratch.
	inlineFrames       [2]Frame
	inlineStreamFrames [2]StreamFrame
}

func (p *packet) Outstanding() bool {
	return !p.IsPathMTUProbePacket && !p.isPathProbePacket && p.IsAckEliciting()
}

func (p *packet) IsAckEliciting() bool {
	return len(p.StreamFrames) > 0 || len(p.Frames) > 0
}

var packetPool = sync.Pool{New: func() any { return &packet{} }}

func getPacket() *packet {
	p := packetPool.Get().(*packet)
	p.StreamFrames = nil
	p.Frames = nil
	p.LargestAcked = 0
	p.Length = 0
	p.EncryptionLevel = protocol.EncryptionLevel(0)
	p.SendTime = 0
	p.IsPathMTUProbePacket = false
	p.includedInBytesInFlight = false
	p.isPathProbePacket = false
	return p
}

// putPacket returns a packet back into packetPool after it has been
// acknowledged or declared lost, clearing inline frame backing arrays as well
// as slice headers so pooled packets never pin frames or payloads across GC
// cycles (even when queueFramesForRetransmission already nil'd p.Frames).
func putPacket(p *packet) {
	clear(p.Frames)
	clear(p.StreamFrames)
	clear(p.inlineFrames[:])
	clear(p.inlineStreamFrames[:])
	p.Frames = nil
	p.StreamFrames = nil
	packetPool.Put(p)
}
