package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

func TestBBRSenderLossTolerant(t *testing.T) {
	rttStats := utils.NewRTTStats()
	rttStats.UpdateRTT(100*time.Millisecond, 0)
	bbr := NewBBRSender(rttStats, 1232)

	initCwnd := bbr.GetCongestionWindow()
	if initCwnd < 32*1232 {
		t.Fatalf("expected healthy initial cwnd, got %d", initCwnd)
	}

	now := monotime.Now()
	for pn := protocol.PacketNumber(1); pn <= 50; pn++ {
		bbr.OnPacketSent(now, pn, 1232, true)
	}
	// Simulate 10% packet losses — BBR must NOT collapse cwnd.
	for pn := protocol.PacketNumber(1); pn <= 50; pn++ {
		if pn%10 == 0 {
			bbr.OnCongestionEvent(pn)
		} else {
			bbr.OnPacketAcked(pn, 30*1232)
		}
	}
	afterCwnd := bbr.GetCongestionWindow()
	if afterCwnd < initCwnd {
		t.Fatalf("BBR cwnd collapsed under random loss: before=%d after=%d", initCwnd, afterCwnd)
	}
}

func TestBBRSenderRingWrap(t *testing.T) {
	rttStats := utils.NewRTTStats()
	rttStats.UpdateRTT(50*time.Millisecond, 0)
	bbr := NewBBRSender(rttStats, 1232).(*bbrSender)

	now := monotime.Now()
	for pn := protocol.PacketNumber(0); pn < bbrSentRingSize+64; pn++ {
		bbr.OnPacketSent(now, pn, 1232, true)
	}
	// Evicted pn=0 must be ignored; wrapped pn=bbrSentRingSize must be ACKed once.
	beforeDeliv := bbr.delivered
	bbr.OnPacketAcked(0, 1232)
	if bbr.delivered != beforeDeliv {
		t.Fatalf("evicted pn=0 advanced delivered from %d to %d", beforeDeliv, bbr.delivered)
	}
	bbr.OnPacketAcked(bbrSentRingSize, 1232)
	if bbr.delivered != beforeDeliv+1232 {
		t.Fatalf("wrapped pn=%d did not advance delivered: got %d", bbrSentRingSize, bbr.delivered)
	}
	// Duplicate ACK must not double-count delivered.
	bbr.OnPacketAcked(bbrSentRingSize, 1232)
	if bbr.delivered != beforeDeliv+1232 {
		t.Fatalf("duplicate ack double-counted delivered: got %d", bbr.delivered)
	}
}

func TestBBRSenderExitsStartupOnPlateau(t *testing.T) {
	rttStats := utils.NewRTTStats()
	rttStats.UpdateRTT(80*time.Millisecond, 0)
	bbr := NewBBRSender(rttStats, 1350).(*bbrSender)

	// Feed 6 rounds of constant delivery rate at full cwnd utilization and verify
	// BBR exits Startup into ProbeBW instead of sticking in Startup.
	const pktSize = protocol.ByteCount(1350)
	var pn protocol.PacketNumber
	for round := 0; round < 6; round++ {
		sentAt := monotime.Now().Add(-80 * time.Millisecond)
		inFlight := bbr.GetCongestionWindow()
		for i := 0; i < 64; i++ {
			bbr.CanSend(inFlight)
			bbr.OnPacketSent(sentAt, pn, pktSize, true)
			pn++
		}
		for i := pn - 64; i < pn; i++ {
			bbr.OnPacketAcked(i, inFlight)
		}
	}
	if bbr.mode != bbrModeProbeBW {
		t.Fatalf("expected BBR to exit Startup to ProbeBW on plateau, still in mode %d", bbr.mode)
	}
}
