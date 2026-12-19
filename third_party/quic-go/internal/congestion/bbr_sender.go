package congestion

import (
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

const (
	bbrInitialCwndPackets = 256
	bbrMinCwndPackets     = 32
	bbrMaxCwndBytes       = 16 << 20 // 16 MiB
	bbrMaxBWRounds        = 10
	bbrStartupGain        = 2.89
	bbrCwndGain           = 2.0
	bbrFullBWThresh       = 1.25
	bbrFullBWRounds       = 3
	bbrSentRingSize       = 1 << 14 // 16384 slots (> bbrMaxCwndBytes / 1232B)
	bbrSentRingMask       = bbrSentRingSize - 1
)

var bbrProbeBWGains = [8]float64{1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0}

type bbrMode uint8

const (
	bbrModeStartup bbrMode = iota
	bbrModeProbeBW
)

type bbrSentSlot struct {
	pn            protocol.PacketNumber // protocol.InvalidPacketNumber means empty
	sentTime      monotime.Time
	bytes         protocol.ByteCount
	delivered     uint64
	deliveredTime monotime.Time
	appLimited    bool
}

type bwSample struct {
	round uint64
	bw    bandwidth
}

// bbrSender is a loss-tolerant BBRv1-style congestion controller for QUIC
// tunnels running over FEC-protected lossy WAN paths (tsubasa patch).
//
// It estimates bottleneck bandwidth from windowed max delivery rate and tracks
// minRTT via rttStats, pacing egress at maxBW*gain while maintaining a cwnd of
// max(minCwnd, 2.5*BDP). Unlike NewReno/CUBIC, random erasure events do not halve
// cwnd, preventing throughput collapse on residual post-FEC loss.
type bbrSender struct {
	rttStats        *utils.RTTStats
	pacer           *pacer
	maxDatagramSize protocol.ByteCount

	mode           bbrMode
	cwnd           protocol.ByteCount
	delivered      uint64
	deliveredTime  monotime.Time
	nextRoundDeliv uint64
	roundCount     uint64
	fullBW         bandwidth
	fullBWRounds   int

	cycleIdx       int
	cycleTimestamp monotime.Time

	bwWindow [bbrMaxBWRounds]bwSample
	maxBW    bandwidth

	// Pointer-free direct-mapped ring indexed by pn&bbrSentRingMask (O(1) send/ack/loss).
	sent             [bbrSentRingSize]bbrSentSlot
	largestSent      protocol.PacketNumber
	appLimitedUntil  uint64
	bytesInFlightEst protocol.ByteCount
}

var _ SendAlgorithm = &bbrSender{}

// NewBBRSender creates a loss-tolerant BBR SendAlgorithm.
func NewBBRSender(rttStats *utils.RTTStats, initialMaxDatagramSize protocol.ByteCount) SendAlgorithm {
	if initialMaxDatagramSize == 0 {
		initialMaxDatagramSize = initialMaxDatagramSizeConst()
	}
	initCwnd := bbrInitialCwndPackets * initialMaxDatagramSize
	b := &bbrSender{
		rttStats:        rttStats,
		pacer:           newPacer(initialMaxDatagramSize),
		maxDatagramSize: initialMaxDatagramSize,
		mode:            bbrModeStartup,
		cwnd:            initCwnd,
		largestSent:     protocol.InvalidPacketNumber,
	}
	for i := range b.sent {
		b.sent[i].pn = protocol.InvalidPacketNumber
	}
	return b
}

func initialMaxDatagramSizeConst() protocol.ByteCount {
	return protocol.ByteCount(protocol.InitialPacketSize)
}

func (b *bbrSender) minRTT() time.Duration {
	if b.rttStats != nil {
		if r := b.rttStats.MinRTT(); r > 0 {
			return r
		}
		if r := b.rttStats.SmoothedRTT(); r > 0 {
			return r
		}
	}
	return 100 * time.Millisecond
}

func (b *bbrSender) pacingGain() float64 {
	if b.mode == bbrModeStartup {
		return bbrStartupGain
	}
	return bbrProbeBWGains[b.cycleIdx]
}

func (b *bbrSender) pacingRate() bandwidth {
	rtt := b.minRTT()
	if rtt < time.Millisecond {
		rtt = time.Millisecond
	}
	gain := b.pacingGain()
	bw := b.maxBW
	// Before we have a real delivery rate sample, pace from current cwnd/rtt.
	if bw == 0 {
		bw = bandwidthFromDelta(b.cwnd, rtt)
	}
	rate := bandwidth(float64(bw) * gain)
	minRate := bandwidthFromDelta(bbrMinCwndPackets*b.maxDatagramSize, rtt)
	if rate < minRate {
		rate = minRate
	}
	return rate
}

func (b *bbrSender) TimeUntilSend() monotime.Time {
	return b.pacer.TimeUntilSend(b.pacingRate())
}

func (b *bbrSender) HasPacingBudget(now monotime.Time) bool {
	return b.pacer.Budget(now, b.pacingRate()) >= b.maxDatagramSize
}

func (b *bbrSender) OnPacketSent(sentTime monotime.Time, pn protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool) {
	b.pacer.SentPacket(sentTime, bytes, b.pacingRate())
	if !isRetransmittable || pn < 0 {
		return
	}
	if b.deliveredTime.IsZero() {
		b.deliveredTime = sentTime
	}
	if pn > b.largestSent || b.largestSent == protocol.InvalidPacketNumber {
		b.largestSent = pn
	}
	b.bytesInFlightEst += bytes
	appLimited := b.bytesInFlightEst < b.cwnd/4
	if appLimited {
		b.appLimitedUntil = b.delivered + uint64(b.bytesInFlightEst)
	}
	b.sent[uint64(pn)&bbrSentRingMask] = bbrSentSlot{
		pn:            pn,
		sentTime:      sentTime,
		bytes:         bytes,
		delivered:     b.delivered,
		deliveredTime: b.deliveredTime,
		appLimited:    b.appLimitedUntil > b.delivered,
	}
}

func (b *bbrSender) CanSend(bytesInFlight protocol.ByteCount) bool {
	b.bytesInFlightEst = bytesInFlight
	return bytesInFlight < b.cwnd
}

func (b *bbrSender) GetCongestionWindow() protocol.ByteCount {
	return b.cwnd
}

func (b *bbrSender) MaybeExitSlowStart() {}

func (b *bbrSender) recordBW(bw bandwidth) {
	if bw == 0 {
		return
	}
	slot := b.roundCount % bbrMaxBWRounds
	if b.bwWindow[slot].round != b.roundCount || bw > b.bwWindow[slot].bw {
		b.bwWindow[slot] = bwSample{round: b.roundCount, bw: bw}
	}
	var best bandwidth
	for _, s := range b.bwWindow {
		if s.bw > best && b.roundCount-s.round < bbrMaxBWRounds {
			best = s.bw
		}
	}
	if best > 0 {
		b.maxBW = best
	}
}

func (b *bbrSender) updateCwnd(ackedBytes protocol.ByteCount) {
	minCwnd := bbrMinCwndPackets * b.maxDatagramSize
	rtt := b.minRTT()
	var bdp protocol.ByteCount
	if b.maxBW > 0 {
		// maxBW is in bits/sec; bytes = (bits/sec / 8) * rtt_sec.
		bytesPerSec := uint64(b.maxBW / bytesPerSecond)
		bdp = protocol.ByteCount(float64(bytesPerSec) * rtt.Seconds())
	}
	target := protocol.ByteCount(float64(bdp)*bbrCwndGain) + 3*b.maxDatagramSize
	if target < minCwnd {
		target = minCwnd
	}
	if target > bbrMaxCwndBytes {
		target = bbrMaxCwndBytes
	}
	if b.mode == bbrModeStartup {
		// Hold at least initial cwnd during startup, and grow along BDP*cwndGain
		// once maxBW is measured so bytesInFlight tracks true BDP and Startup
		// exits cleanly on rate-capped bottlenecks.
		initCwnd := bbrInitialCwndPackets * b.maxDatagramSize
		if target < initCwnd {
			target = initCwnd
		}
		if b.maxBW == 0 {
			grown := b.cwnd + ackedBytes
			if grown > target {
				target = grown
			}
		}
	}
	b.cwnd = target
	if b.cwnd < minCwnd {
		b.cwnd = minCwnd
	}
	if b.cwnd > bbrMaxCwndBytes {
		b.cwnd = bbrMaxCwndBytes
	}
}

func (b *bbrSender) OnPacketAcked(pn protocol.PacketNumber, priorInFlight protocol.ByteCount) {
	if pn < 0 {
		return
	}
	slot := &b.sent[uint64(pn)&bbrSentRingMask]
	if slot.pn != pn {
		return
	}
	info := *slot
	slot.pn = protocol.InvalidPacketNumber
	now := monotime.Now()
	b.delivered += uint64(info.bytes)
	b.deliveredTime = now
	if b.appLimitedUntil > 0 && b.delivered > b.appLimitedUntil {
		b.appLimitedUntil = 0
	}

	// Track RTT rounds.
	roundStart := false
	if info.delivered >= b.nextRoundDeliv {
		b.nextRoundDeliv = b.delivered
		b.roundCount++
		roundStart = true
	}

	// Compute delivery rate over max(ack_elapsed, send_elapsed).
	sendElapsed := now.Sub(info.sentTime)
	ackElapsed := now.Sub(info.deliveredTime)
	interval := max(sendElapsed, ackElapsed)
	if interval >= time.Millisecond {
		delivBytes := protocol.ByteCount(b.delivered - info.delivered)
		if delivBytes > 0 {
			rate := bandwidthFromDelta(delivBytes, interval)
			if !info.appLimited || rate > b.maxBW {
				b.recordBW(rate)
			}
		}
	}

	if b.mode == bbrModeStartup && roundStart && b.appLimitedUntil == 0 {
		if b.maxBW >= bandwidth(float64(b.fullBW)*bbrFullBWThresh) {
			b.fullBW = b.maxBW
			b.fullBWRounds = 0
		} else {
			b.fullBWRounds++
			if b.fullBWRounds >= bbrFullBWRounds {
				b.mode = bbrModeProbeBW
				// Enter ProbeBW on the Drain slot (0.75x) so any queue built
				// during Startup drains immediately before steady 1.0x cruising.
				b.cycleIdx = 1
				b.cycleTimestamp = now
			}
		}
	}

	if b.mode == bbrModeProbeBW {
		if b.cycleTimestamp.IsZero() {
			b.cycleTimestamp = now
		} else if now.Sub(b.cycleTimestamp) >= b.minRTT() {
			b.cycleIdx = (b.cycleIdx + 1) % len(bbrProbeBWGains)
			b.cycleTimestamp = now
		}
	}

	b.updateCwnd(info.bytes)
}

func (b *bbrSender) OnCongestionEvent(pn protocol.PacketNumber) {
	// Clean up lost packet state, but do NOT slash cwnd: over FEC-protected WAN
	// paths residual losses are random erasures, not queue-overflow signals.
	if pn < 0 {
		return
	}
	slot := &b.sent[uint64(pn)&bbrSentRingMask]
	if slot.pn == pn {
		slot.pn = protocol.InvalidPacketNumber
	}
}

func (b *bbrSender) OnSpuriousLoss(protocol.PacketNumber) {}

func (b *bbrSender) SetMaxDatagramSize(s protocol.ByteCount) {
	if s > 0 {
		b.maxDatagramSize = s
		b.pacer.SetMaxDatagramSize(s)
	}
}
