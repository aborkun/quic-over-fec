package ackhandler

import (
	"fmt"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"

	"github.com/stretchr/testify/require"
)

func TestMigratedPathPreservesBBR(t *testing.T) {
	rttStats := utils.NewRTTStats()
	connStats := &utils.ConnectionStats{}
	sph := NewSentPacketHandler(
		0,
		1200,
		rttStats,
		connStats,
		true,
		false,
		nil,
		protocol.PerspectiveClient,
		nil,
		utils.DefaultLogger,
	)
	h := sph.(*sentPacketHandler)
	h.SetL4Options(true, 28, 1200)
	bbrInitCWND := h.congestion.GetCongestionWindow()
	now := monotime.Now()
	sph.DropPackets(protocol.EncryptionInitial, now)
	sph.DropPackets(protocol.EncryptionHandshake, now)

	sph.MigratedPath(now, 1200)
	require.Equal(t, "*congestion.bbrSender", fmt.Sprintf("%T", h.congestion))
	require.Equal(t, bbrInitCWND, h.congestion.GetCongestionWindow())
	require.Equal(t, uint64(bbrInitCWND), connStats.CongestionWindow.Load())
}

func TestMigratedPathClearsAllPathProbes(t *testing.T) {
	rttStats := utils.NewRTTStats()
	sph := NewSentPacketHandler(
		0,
		1200,
		rttStats,
		&utils.ConnectionStats{},
		true,
		false,
		nil,
		protocol.PerspectiveClient,
		nil,
		utils.DefaultLogger,
	)
	now := monotime.Now()
	sph.DropPackets(protocol.EncryptionInitial, now)
	sph.DropPackets(protocol.EncryptionHandshake, now)

	var packets packetTracker
	for range 3 {
		pn := sph.PopPacketNumber(protocol.PacketNumberSpaceAppData)
		sph.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{packets.NewPingFrame(pn)}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, true)
	}
	h := sph.(*sentPacketHandler)
	require.True(t, h.hist.HasOutstandingPathProbes())
	h.appDataPackets.lossTime = now.Add(time.Second)

	sph.MigratedPath(now, 1200)
	require.False(t, h.hist.HasOutstandingPathProbes())
	require.False(t, h.hist.HasPathProbePlaceholders())
	require.Zero(t, h.appDataPackets.lossTime)
	require.Zero(t, sph.GetLossDetectionTimeout())
	require.NoError(t, sph.OnLossDetectionTimeout(now.Add(2*pathProbePacketLossTimeout)))
	require.Empty(t, packets.Lost)
}
