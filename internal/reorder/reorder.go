// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package reorder is a receive-side resequencing buffer for the tunnel's inner
// datagram stream.
//
// tsubasa carries the application's own transport (often TCP) end-to-end over an
// unreliable UDP wire. When the path reorders wire datagrams — common on long
// China↔overseas routes that spray packets across multiple links — the inner
// TCP sees out-of-order segments, emits duplicate ACKs, and the sender triggers
// spurious fast-retransmits that collapse its congestion window. (QUIC-based
// transports tolerate reordering natively; an IP/TCP-carrying tunnel must
// resequence.)
//
// Buffer restores send order using a per-link sequence number stamped on each
// inner DATA/FRAG frame. In-order arrivals pass straight through with zero added
// latency; an out-of-order arrival is held only until the gap ahead of it is
// filled, a depth bound is hit, or a hold timeout elapses (a genuinely lost
// packet, so the gap is skipped rather than stalling head-of-line forever).
//
// Sequence numbers are 32-bit and compared modulo 2^32, so a long-lived session
// that wraps is handled. Buffer is not goroutine-safe; the relay drives one per
// receive direction from its single receive goroutine.
package reorder

import "time"

// seqLess reports whether a is strictly before b in modulo-2^32 order (the half
// of the space "behind" b). Mirrors TCP/QUIC sequence comparison.
func seqLess(a, b uint32) bool { return int32(a-b) < 0 }

type pending struct {
	payload []byte
	at      time.Time
}

// Buffer resequences an inner datagram stream by sequence number.
type Buffer struct {
	start    uint32 // sequence the sender's stream begins at (tsubasa: 0 per link)
	next     uint32 // next sequence number to emit
	maxDepth int    // emit past a gap once this many packets are held (HoL bound)
	hold     time.Duration
	buf      map[uint32]pending
	oldest   time.Time // arrival time of the longest-waiting held packet

	late      time.Duration        // how long a skipped sequence may still be delivered (0: never)
	skipped   map[uint32]time.Time // sequences given up on, and when
	skipOrder []uint32             // the same sequences, oldest first, bounding the set
}

// New returns a Buffer expecting the sender's stream to begin at `start` (so an
// early packet that the path reordered ahead of `start` is held, not dropped). It
// holds an out-of-order packet at most `hold` and never buffers more than maxDepth
// before skipping a gap. Floors are applied (depth>=8, hold>=1ms).
func New(start uint32, maxDepth int, hold time.Duration) *Buffer {
	if maxDepth < 8 {
		maxDepth = 8
	}
	if hold < time.Millisecond {
		hold = time.Millisecond
	}
	return &Buffer{start: start, next: start, maxDepth: maxDepth, hold: hold, buf: make(map[uint32]pending)}
}

// Push offers one inner datagram (seq, payload) that arrived at now, and returns
// the datagrams that are now deliverable, in ascending sequence order. The
// returned slices are the same payloads passed in (the caller owns them). A
// duplicate or already-passed sequence yields nothing.
func (b *Buffer) Push(seq uint32, payload []byte, now time.Time) [][]byte {
	switch {
	case seq == b.next:
		out := [][]byte{payload}
		b.next++
		return append(out, b.drain()...)
	case seqLess(seq, b.next):
		if at, ok := b.skipped[seq]; ok {
			delete(b.skipped, seq) // late or not, at most once
			if now.Sub(at) <= b.late {
				return [][]byte{payload} // given up on, yet here after all: deliver it late
			}
		}
		return nil // old / duplicate — already delivered, or skipped too long ago
	default:
		if _, ok := b.buf[seq]; !ok {
			if len(b.buf) == 0 || b.oldest.IsZero() {
				b.oldest = now
			}
			b.buf[seq] = pending{payload, now}
		}
		if len(b.buf) >= b.maxDepth {
			return b.skipToFirst(now) // depth bound: stop waiting on the gap
		}
		return nil
	}
}

// Flush releases packets stuck behind a gap that has now waited longer than the
// hold timeout (a lost packet that will never arrive), in order. Call it on a
// timer roughly every hold interval; it is a no-op when nothing is overdue.
func (b *Buffer) Flush(now time.Time) [][]byte {
	if len(b.buf) == 0 {
		return nil
	}
	if now.Sub(b.oldest) < b.hold {
		return nil
	}
	return b.skipToFirst(now)
}

// Pending reports how many out-of-order packets are currently held.
func (b *Buffer) Pending() int { return len(b.buf) }

// AcceptLate lets a sequence the buffer skipped as lost still be delivered, once,
// if it turns up within window of being skipped. A datagram rebuilt from a
// retransmitted repair arrives after its gap was given up on, and for the
// transport inside, late beats never. A window of 0, the default, drops every
// sequence behind the stream.
func (b *Buffer) AcceptLate(window time.Duration) {
	b.late = window
	if window <= 0 {
		b.skipped, b.skipOrder = nil, nil
	} else if b.skipped == nil {
		b.skipped = make(map[uint32]time.Time)
	}
}

// Reset returns the buffer to its start sequence and drops anything held. Call it
// when the underlying session re-handshakes, since the peer's sequence space
// restarts (otherwise the fresh low sequences look like old packets).
func (b *Buffer) Reset() {
	b.next = b.start
	b.oldest = time.Time{}
	for k := range b.buf {
		delete(b.buf, k)
	}
	for k := range b.skipped {
		delete(b.skipped, k)
	}
	b.skipOrder = b.skipOrder[:0]
}

// skipToFirst declares the gap before the earliest held packet lost: it advances
// next to that packet's sequence and drains the now-contiguous run.
func (b *Buffer) skipToFirst(now time.Time) [][]byte {
	if len(b.buf) == 0 {
		return nil
	}
	first := b.minSeq()
	b.noteSkipped(b.next, first, now)
	b.next = first
	return b.drain()
}

// noteSkipped remembers the sequences [from, to) given up on, so they can still be
// delivered late. It keeps the most recent 4*maxDepth, and forgets any skipped
// longer ago than the late window.
func (b *Buffer) noteSkipped(from, to uint32, now time.Time) {
	if b.late <= 0 {
		return
	}
	limit := 4 * b.maxDepth
	if to-from > uint32(limit) {
		from = to - uint32(limit)
	}
	for s := from; s != to; s++ {
		b.skipped[s] = now
		b.skipOrder = append(b.skipOrder, s)
	}
	drop := 0
	for drop < len(b.skipOrder) {
		at, ok := b.skipped[b.skipOrder[drop]]
		if ok && len(b.skipOrder)-drop <= limit && now.Sub(at) <= b.late {
			break
		}
		delete(b.skipped, b.skipOrder[drop])
		drop++
	}
	if drop > 0 {
		b.skipOrder = append(b.skipOrder[:0], b.skipOrder[drop:]...)
	}
}

// drain pulls contiguous packets starting at next out of the buffer, advancing
// next past each, until a gap is reached.
func (b *Buffer) drain() [][]byte {
	var out [][]byte
	for {
		p, ok := b.buf[b.next]
		if !ok {
			break
		}
		out = append(out, p.payload)
		delete(b.buf, b.next)
		b.next++
	}
	b.refreshOldest()
	return out
}

// minSeq returns the earliest (mod-2^32) sequence still held. Caller ensures buf
// is non-empty.
func (b *Buffer) minSeq() uint32 {
	first := true
	var min uint32
	for s := range b.buf {
		if first || seqLess(s, min) {
			min, first = s, false
		}
	}
	return min
}

// refreshOldest recomputes the longest-waiting held packet's arrival time after
// the buffer changed, so the hold timeout tracks the current head-of-line gap.
func (b *Buffer) refreshOldest() {
	if len(b.buf) == 0 {
		b.oldest = time.Time{}
		return
	}
	first := true
	var oldest time.Time
	for _, p := range b.buf {
		if first || p.at.Before(oldest) {
			oldest, first = p.at, false
		}
	}
	b.oldest = oldest
}
