package ackhandler

import (
	"iter"
	"slices"

	"github.com/quic-go/quic-go/internal/protocol"
)

// interval is an interval from one PacketNumber to the other
type interval struct {
	Start protocol.PacketNumber
	End   protocol.PacketNumber
}

const (
	// RFC 6479 sliding bitmap window for duplicate/replay detection independent of
	// protocol.MaxNumAckRanges. On high-loss + jitter paths (e.g. 60% loss, ±15ms
	// jitter), 64 ACK ranges span only ~160-250 packet numbers (~10ms at high
	// rates), so tying IsPotentiallyDuplicate to ACK-range eviction silently drops
	// live jitter-delayed packets. Keeping an 8128-packet exact bitmap (1 KiB) lets
	// ACK frames stay <= MaxNumAckRanges without discarding delayed packets.
	dupWindowBlocks = 128
	dupWindowBits   = 64
	dupWindowSize   = (dupWindowBlocks - 1) * dupWindowBits // 8128 packets
)

// The receivedPacketHistory stores if a packet number has already been received.
// It generates ACK ranges which can be used to assemble an ACK frame.
// It does not store packet contents.
type receivedPacketHistory struct {
	ranges []interval // maximum length: protocol.MaxNumAckRanges

	deletedBelow protocol.PacketNumber // explicit DeleteBelow floor (e.g. IgnoreBelow)
	rangeFloor   protocol.PacketNumber // lowest PN still eligible for ranges after MaxNumAckRanges eviction

	seen    [dupWindowBlocks]uint64
	seenMax protocol.PacketNumber
	hasSeen bool
}

func newReceivedPacketHistory() *receivedPacketHistory {
	return &receivedPacketHistory{
		deletedBelow: protocol.InvalidPacketNumber,
		rangeFloor:   protocol.InvalidPacketNumber,
	}
}

func (h *receivedPacketHistory) isDupOrTooOld(p protocol.PacketNumber) bool {
	if p < 0 {
		return true
	}
	if h.deletedBelow != protocol.InvalidPacketNumber && p < h.deletedBelow {
		return true
	}
	if !h.hasSeen || p > h.seenMax {
		return false
	}
	if h.seenMax-p >= dupWindowSize {
		return true
	}
	up := uint64(p)
	return (h.seen[(up/dupWindowBits)%dupWindowBlocks] & (uint64(1) << (up % dupWindowBits))) != 0
}

func (h *receivedPacketHistory) markSeen(p protocol.PacketNumber) {
	up := uint64(p)
	blk := up / dupWindowBits
	bit := uint64(1) << (up % dupWindowBits)
	if !h.hasSeen {
		h.seen[blk%dupWindowBlocks] = bit
		h.seenMax = p
		h.hasSeen = true
		return
	}
	if p > h.seenMax {
		curBlk := uint64(h.seenMax) / dupWindowBits
		if blk-curBlk >= dupWindowBlocks {
			clear(h.seen[:])
		} else {
			for b := curBlk + 1; b <= blk; b++ {
				h.seen[b%dupWindowBlocks] = 0
			}
		}
		h.seenMax = p
	}
	h.seen[blk%dupWindowBlocks] |= bit
}

// ReceivedPacket registers a packet with PacketNumber p and updates the ranges
func (h *receivedPacketHistory) ReceivedPacket(p protocol.PacketNumber) bool /* is a new packet (and not a duplicate / delayed packet) */ {
	if h.isDupOrTooOld(p) {
		return false
	}
	h.markSeen(p)

	// Packet was never seen before and is within the duplicate-detection window,
	// but falls below ACK ranges already evicted due to MaxNumAckRanges.
	// Accept it without growing or perturbing the bounded ACK range list.
	if h.rangeFloor != protocol.InvalidPacketNumber && p < h.rangeFloor {
		return true
	}

	h.addToRanges(p)
	// Evict the oldest ACK range if we're tracking too many of them, keeping
	// wire ACK frames bounded without shrinking the duplicate-detection window.
	if len(h.ranges) > protocol.MaxNumAckRanges {
		evictedEnd := h.ranges[0].End
		h.ranges = slices.Delete(h.ranges, 0, 1)
		if h.rangeFloor == protocol.InvalidPacketNumber || evictedEnd+1 > h.rangeFloor {
			h.rangeFloor = evictedEnd + 1
		}
	}
	return true
}

func (h *receivedPacketHistory) addToRanges(p protocol.PacketNumber) bool /* is a new packet (and not a duplicate / delayed packet) */ {
	if len(h.ranges) == 0 {
		h.ranges = append(h.ranges, interval{Start: p, End: p})
		return true
	}

	for i := len(h.ranges) - 1; i >= 0; i-- {
		// p already included in an existing range. Nothing to do here
		if p >= h.ranges[i].Start && p <= h.ranges[i].End {
			return false
		}

		if h.ranges[i].End == p-1 { // extend a range at the end
			h.ranges[i].End = p
			return true
		}
		if h.ranges[i].Start == p+1 { // extend a range at the beginning
			h.ranges[i].Start = p

			if i > 0 && h.ranges[i-1].End+1 == h.ranges[i].Start { // merge two ranges
				h.ranges[i-1].End = h.ranges[i].End
				h.ranges = slices.Delete(h.ranges, i, i+1)
			}
			return true
		}

		// create a new range after the current one
		if p > h.ranges[i].End {
			h.ranges = slices.Insert(h.ranges, i+1, interval{Start: p, End: p})
			return true
		}
	}

	// create a new range at the beginning
	h.ranges = slices.Insert(h.ranges, 0, interval{Start: p, End: p})
	return true
}

// DeleteBelow deletes all entries below (but not including) p
func (h *receivedPacketHistory) DeleteBelow(p protocol.PacketNumber) {
	if p < h.deletedBelow {
		return
	}
	h.deletedBelow = p
	if h.rangeFloor == protocol.InvalidPacketNumber || p > h.rangeFloor {
		h.rangeFloor = p
	}

	if len(h.ranges) == 0 {
		return
	}

	idx := -1
	for i := 0; i < len(h.ranges); i++ {
		if h.ranges[i].End < p { // delete a whole range
			idx = i
		} else if p > h.ranges[i].Start && p <= h.ranges[i].End {
			h.ranges[i].Start = p
			break
		} else { // no ranges affected. Nothing to do
			break
		}
	}
	if idx >= 0 {
		h.ranges = slices.Delete(h.ranges, 0, idx+1)
	}
}

// Backward returns an iterator over the ranges in reverse order
func (h *receivedPacketHistory) Backward() iter.Seq[interval] {
	return func(yield func(interval) bool) {
		for i := len(h.ranges) - 1; i >= 0; i-- {
			if !yield(h.ranges[i]) {
				return
			}
		}
	}
}

func (h *receivedPacketHistory) HighestMissingUpTo(p protocol.PacketNumber) protocol.PacketNumber {
	floor := h.deletedBelow
	if h.rangeFloor != protocol.InvalidPacketNumber && (floor == protocol.InvalidPacketNumber || h.rangeFloor > floor) {
		floor = h.rangeFloor
	}
	if len(h.ranges) == 0 || (floor != protocol.InvalidPacketNumber && p < floor) {
		return protocol.InvalidPacketNumber
	}
	p = min(h.ranges[len(h.ranges)-1].End, p)
	for i := len(h.ranges) - 1; i >= 0; i-- {
		r := h.ranges[i]
		if p >= r.Start && p <= r.End { // p is contained in this range
			highest := r.Start - 1 // highest packet in the gap before this range
			if floor != protocol.InvalidPacketNumber && highest < floor {
				return protocol.InvalidPacketNumber
			}
			return highest
		}
		if i >= 1 && p > h.ranges[i-1].End && p <= r.Start {
			// p is in the gap between the previous range and this range
			return p
		}
	}
	return p
}

func (h *receivedPacketHistory) IsPotentiallyDuplicate(p protocol.PacketNumber) bool {
	return h.isDupOrTooOld(p)
}
