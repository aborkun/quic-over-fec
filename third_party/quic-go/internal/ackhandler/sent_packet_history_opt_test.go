package ackhandler

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

func TestSentPacketHistoryPacketsFromAndRemove(t *testing.T) {
	h := newSentPacketHistory()
	for pn := protocol.PacketNumber(10); pn < 30; pn++ {
		if pn == 15 || pn == 16 || pn == 22 {
			continue // skipped packet numbers -> nil slots
		}
		h.SentPacket(pn, &packet{EncryptionLevel: protocol.Encryption1RTT})
	}

	collect := func(start protocol.PacketNumber) []protocol.PacketNumber {
		var out []protocol.PacketNumber
		for pn := range h.PacketsFrom(start) {
			out = append(out, pn)
		}
		return out
	}

	// Start past end returns empty.
	if got := collect(30); len(got) != 0 {
		t.Fatalf("PacketsFrom(30) = %v, want empty", got)
	}
	// Start inside a nil gap jumps cleanly to the next live packet.
	got := collect(15)
	if len(got) == 0 || got[0] != 17 || got[len(got)-1] != 29 {
		t.Fatalf("PacketsFrom(15) = %v, want [17..29]", got)
	}
	// Remove non-zero index followed by nil slots preserves h.packets[0] != nil,
	// and removing index 0 compacts leading nils.
	if err := h.Remove(17); err != nil {
		t.Fatalf("Remove(17): %v", err)
	}
	if h.FirstPacketNumber() != 10 {
		t.Fatalf("FirstPacketNumber after Remove(17) = %d, want 10", h.FirstPacketNumber())
	}
	for _, pn := range []protocol.PacketNumber{11, 12, 13, 14} {
		if err := h.Remove(pn); err != nil {
			t.Fatalf("Remove(%d): %v", pn, err)
		}
	}
	if err := h.Remove(10); err != nil {
		t.Fatalf("Remove(10): %v", err)
	}
	if h.FirstPacketNumber() != 18 {
		t.Fatalf("FirstPacketNumber after Remove(10) = %d, want 18", h.FirstPacketNumber())
	}
}

func TestDetectLostPacketsEarlyBreakWithAndWithoutPathProbes(t *testing.T) {
	rttStats := utils.NewRTTStats()
	rttStats.UpdateRTT(100*time.Millisecond, 0)
	var connStats utils.ConnectionStats
	h := NewSentPacketHandler(0, 1200, rttStats, &connStats, true, false, nil, protocol.PerspectiveServer, nil, utils.DefaultLogger).(*sentPacketHandler)
	h.packetThresholdDisabled = true

	t0 := monotime.Now()
	// Send 100 packets across [t0, t0+99ms].
	for i := 0; i < 100; i++ {
		h.SentPacket(t0.Add(time.Duration(i)*time.Millisecond), protocol.PacketNumber(i), protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	}
	// ACK packet 99 at t0+150ms (LatestRTT=51ms -> SmoothedRTT=(7*100+51)/8=93.875ms,
	// lossDelay=93.875*9/8=105.6ms -> lostSendTime=t0+44.4ms -> packets 0..44 lost).
	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 99, Largest: 99}}}
	if _, err := h.ReceivedAck(ack, protocol.Encryption1RTT, t0.Add(150*time.Millisecond)); err != nil {
		t.Fatalf("ReceivedAck: %v", err)
	}
	if got := h.hist.FirstPacketNumber(); got != 45 {
		t.Fatalf("FirstPacketNumber after early-break loss detection = %d, want 45", got)
	}
	if h.appDataPackets.lossTime.IsZero() {
		t.Fatal("expected non-zero appData lossTime")
	}

	// Verify path probe placeholder (zero SendTime) after non-lost packets is
	// still declared lost even AFTER RemovePathProbe has cleared pathProbePackets
	// (HasOutstandingPathProbes() == false while placeholder remains in h.packets).
	h.SentPacket(t0.Add(160*time.Millisecond), 100, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, true)
	h.SentPacket(t0.Add(161*time.Millisecond), 101, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	h.hist.RemovePathProbe(100)
	if h.hist.HasOutstandingPathProbes() {
		t.Fatal("expected HasOutstandingPathProbes() == false after RemovePathProbe")
	}
	if !h.hist.HasPathProbePlaceholders() {
		t.Fatal("expected HasPathProbePlaceholders() == true before detectLostPackets clears PN 100")
	}
	ack2 := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 101, Largest: 101}}}
	if _, err := h.ReceivedAck(ack2, protocol.Encryption1RTT, t0.Add(162*time.Millisecond)); err != nil {
		t.Fatalf("ReceivedAck with path probe placeholder: %v", err)
	}
	for pn := range h.hist.PacketsFrom(100) {
		if pn == 100 {
			t.Fatal("path probe placeholder PN 100 was skipped by detectLostPackets")
		}
	}
	if h.hist.HasPathProbePlaceholders() {
		t.Fatal("expected HasPathProbePlaceholders() == false after PN 100 declared lost")
	}
}

func TestReceivedPacketHistoryJitterWindowBeyondMaxNumAckRanges(t *testing.T) {
	h := newReceivedPacketHistory()

	// Receive 100 gapped packets (2, 4, 6, ..., 200), forcing >36 evictions past
	// MaxNumAckRanges=64. Even packet 0 and odd packets 1, 3, 5, ... were never
	// received and simulate live jitter-delayed packets arriving late.
	for i := 1; i <= 100; i++ {
		pn := protocol.PacketNumber(2 * i)
		if h.IsPotentiallyDuplicate(pn) {
			t.Fatalf("pn %d falsely flagged as duplicate", pn)
		}
		if !h.ReceivedPacket(pn) {
			t.Fatalf("ReceivedPacket(%d) = false, want true", pn)
		}
	}
	if len(h.ranges) != protocol.MaxNumAckRanges {
		t.Fatalf("len(ranges) = %d, want %d", len(h.ranges), protocol.MaxNumAckRanges)
	}

	// Previously received packets evicted from ranges must STILL be rejected as duplicates.
	for _, dup := range []protocol.PacketNumber{2, 4, 10, 50} {
		if !h.IsPotentiallyDuplicate(dup) {
			t.Fatalf("evicted duplicate %d was not rejected", dup)
		}
		if h.ReceivedPacket(dup) {
			t.Fatalf("ReceivedPacket(%d) accepted duplicate", dup)
		}
	}

	// Unseen jitter-delayed packets below rangeFloor (within dupWindowSize) must be
	// accepted once, must not grow ranges past MaxNumAckRanges, and must reject replays.
	for _, delayed := range []protocol.PacketNumber{0, 1, 3, 5, 19, 41} {
		if h.IsPotentiallyDuplicate(delayed) {
			t.Fatalf("unseen delayed pn %d falsely rejected as duplicate", delayed)
		}
		if !h.ReceivedPacket(delayed) {
			t.Fatalf("ReceivedPacket(%d) = false, want true", delayed)
		}
		if len(h.ranges) > protocol.MaxNumAckRanges {
			t.Fatalf("len(ranges) grew to %d after delayed pn %d", len(h.ranges), delayed)
		}
		if !h.IsPotentiallyDuplicate(delayed) {
			t.Fatalf("replay of delayed pn %d was not rejected", delayed)
		}
		if h.ReceivedPacket(delayed) {
			t.Fatalf("ReceivedPacket(%d) accepted replay", delayed)
		}
	}

	// Packets older than dupWindowSize behind seenMax must be rejected as too old.
	h.ReceivedPacket(dupWindowSize + 500)
	if !h.IsPotentiallyDuplicate(500) {
		t.Fatalf("packet at exact age dupWindowSize (%d behind %d) should be rejected", dupWindowSize, dupWindowSize+500)
	}
	if h.IsPotentiallyDuplicate(501) {
		t.Fatalf("unseen packet at age dupWindowSize-1 should be accepted")
	}

	// Randomized equivalence check against reference map under 60% loss + 400-pn reorder.
	refH := newReceivedPacketHistory()
	rng := rand.New(rand.NewPCG(12345, 67890))
	seenRef := make(map[protocol.PacketNumber]bool)
	var maxSeen protocol.PacketNumber
	hasMax := false
	delBelow := protocol.InvalidPacketNumber
	var pending []protocol.PacketNumber

	checkPN := func(pn protocol.PacketNumber) {
		wantDup := (delBelow != protocol.InvalidPacketNumber && pn < delBelow) ||
			(hasMax && pn <= maxSeen && (maxSeen-pn >= dupWindowSize || seenRef[pn]))
		if got := refH.IsPotentiallyDuplicate(pn); got != wantDup {
			t.Fatalf("pn=%d max=%d delBelow=%d: IsPotentiallyDuplicate=%v want %v", pn, maxSeen, delBelow, got, wantDup)
		}
		if got := refH.ReceivedPacket(pn); got != !wantDup {
			t.Fatalf("pn=%d max=%d delBelow=%d: ReceivedPacket=%v want %v", pn, maxSeen, delBelow, got, !wantDup)
		}
		if !wantDup {
			seenRef[pn] = true
			if !hasMax || pn > maxSeen {
				maxSeen = pn
				hasMax = true
			}
		}
		if len(refH.ranges) > protocol.MaxNumAckRanges {
			t.Fatalf("ranges exceeded MaxNumAckRanges: %d", len(refH.ranges))
		}
	}

	for pn := protocol.PacketNumber(0); pn < 12000; pn++ {
		if rng.Float64() < 0.60 {
			continue // 60% loss
		}
		pending = append(pending, pn)
		if len(pending) > 160 {
			idx := rng.IntN(len(pending))
			p := pending[idx]
			pending[idx] = pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			checkPN(p)
			if rng.IntN(7) == 0 {
				checkPN(p) // true duplicate
			}
		}
		if pn > 0 && pn%3000 == 0 && pn > 1200 {
			delBelow = pn - 1200
			refH.DeleteBelow(delBelow)
		}
	}
	for _, p := range pending {
		checkPN(p)
	}
}

func TestDetectAndRemoveAckedPacketsMultiRangeGaps(t *testing.T) {
	rttStats := utils.NewRTTStats()
	rttStats.UpdateRTT(50*time.Millisecond, 0)
	var connStats utils.ConnectionStats
	h := NewSentPacketHandler(0, 1200, rttStats, &connStats, true, false, nil, protocol.PerspectiveServer, nil, utils.DefaultLogger).(*sentPacketHandler)

	t0 := monotime.Now()
	for pn := protocol.PacketNumber(0); pn < 30; pn++ {
		if pn == 7 || pn == 19 {
			h.hist.SkippedPacket(pn)
			continue
		}
		h.SentPacket(t0.Add(time.Duration(pn)*time.Millisecond), pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	}
	// Remove 0..4 to advance firstPacketNumber to 5.
	for pn := protocol.PacketNumber(0); pn <= 4; pn++ {
		if err := h.hist.Remove(pn); err != nil {
			t.Fatalf("Remove(%d): %v", pn, err)
		}
	}

	// ACK spans ranges below firstPN (0..2), straddling firstPN (3..6), across a gap
	// (10..12), skipping skipped PN 19 (18..18, 20..21), and past lastPN (28..35).
	ack := &wire.AckFrame{
		AckRanges: []wire.AckRange{
			{Smallest: 28, Largest: 35},
			{Smallest: 20, Largest: 21},
			{Smallest: 18, Largest: 18},
			{Smallest: 10, Largest: 12},
			{Smallest: 3, Largest: 6},
			{Smallest: 0, Largest: 2},
		},
	}
	acked, hasAE, err := h.detectAndRemoveAckedPackets(ack, protocol.Encryption1RTT)
	if err != nil {
		t.Fatalf("detectAndRemoveAckedPackets: %v", err)
	}
	if !hasAE {
		t.Fatal("expected hasAckEliciting = true")
	}
	want := []protocol.PacketNumber{5, 6, 10, 11, 12, 18, 20, 21, 28, 29}
	if len(acked) != len(want) {
		t.Fatalf("acked count = %d, want %d", len(acked), len(want))
	}
	for i, w := range want {
		if acked[i].PacketNumber != w {
			t.Fatalf("acked[%d] = %d, want %d", i, acked[i].PacketNumber, w)
		}
	}
	// FirstPacketNumber should have compacted past 5, 6, and skipped 7 -> 8.
	if got := h.hist.FirstPacketNumber(); got != 8 {
		t.Fatalf("FirstPacketNumber = %d, want 8", got)
	}
}
