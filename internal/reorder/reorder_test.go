// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package reorder

import (
	"testing"
	"time"
)

// p makes a 1-byte payload tagged with seq's low byte, so emitted order is checkable.
func p(seq uint32) []byte { return []byte{byte(seq)} }

// order extracts the low-byte tag from a batch of emitted payloads.
func order(out [][]byte) []byte {
	b := make([]byte, len(out))
	for i, o := range out {
		b[i] = o[0]
	}
	return b
}

func eq(t *testing.T, got [][]byte, want ...byte) {
	t.Helper()
	if string(order(got)) != string(want) {
		t.Fatalf("emitted %v, want %v", order(got), want)
	}
}

func TestInOrderPassesThrough(t *testing.T) {
	b := New(0, 64, 50*time.Millisecond)
	now := time.Unix(0, 0)
	eq(t, b.Push(0, p(0), now), 0)
	eq(t, b.Push(1, p(1), now), 1)
	eq(t, b.Push(2, p(2), now), 2)
	if b.Pending() != 0 {
		t.Fatalf("nothing should be held, have %d", b.Pending())
	}
}

func TestHonorsStartSeq(t *testing.T) {
	b := New(1000, 64, 50*time.Millisecond)
	now := time.Unix(0, 0)
	eq(t, b.Push(1000, p(1000&0xff), now), byte(1000&0xff)) // matches the configured start
	eq(t, b.Push(1001, p(1001&0xff), now), byte(1001&0xff))
}

// TestEarlyReorderNotDropped is the regression for the start-anchor bug: a packet
// the path delivered ahead of the stream's first sequence must be held until the
// earlier ones arrive, not dropped as "old".
func TestEarlyReorderNotDropped(t *testing.T) {
	b := New(0, 64, 50*time.Millisecond)
	now := time.Unix(0, 0)
	if got := b.Push(2, p(2), now); len(got) != 0 { // seq 2 arrives before 0,1
		t.Fatalf("early seq 2 should be held, emitted %v", order(got))
	}
	eq(t, b.Push(0, p(0), now), 0)    // start arrives -> emit 0
	eq(t, b.Push(1, p(1), now), 1, 2) // gap filled -> 1,2
}

func TestReorderHeldThenReleased(t *testing.T) {
	b := New(0, 64, 50*time.Millisecond)
	now := time.Unix(0, 0)
	eq(t, b.Push(0, p(0), now), 0) // emits 0
	if got := b.Push(2, p(2), now); len(got) != 0 {
		t.Fatalf("seq 2 should be held, emitted %v", order(got))
	}
	if got := b.Push(3, p(3), now); len(got) != 0 {
		t.Fatalf("seq 3 should be held, emitted %v", order(got))
	}
	if b.Pending() != 2 {
		t.Fatalf("want 2 held, have %d", b.Pending())
	}
	eq(t, b.Push(1, p(1), now), 1, 2, 3) // gap filled -> 1,2,3 in order
	if b.Pending() != 0 {
		t.Fatalf("buffer should be empty, have %d", b.Pending())
	}
}

func TestDuplicatesAndOldDropped(t *testing.T) {
	b := New(5, 64, 50*time.Millisecond)
	now := time.Unix(0, 0)
	eq(t, b.Push(5, p(5), now), 5)
	eq(t, b.Push(6, p(6), now), 6)
	if got := b.Push(5, p(5), now); len(got) != 0 { // already delivered
		t.Fatalf("duplicate seq 5 should drop, emitted %v", order(got))
	}
	if got := b.Push(6, p(6), now); len(got) != 0 {
		t.Fatalf("duplicate seq 6 should drop, emitted %v", order(got))
	}
}

func TestLostGapTimesOut(t *testing.T) {
	b := New(0, 64, 50*time.Millisecond)
	t0 := time.Unix(0, 0)
	eq(t, b.Push(0, p(0), t0), 0) // emits 0; next=1
	// seq 1 is lost; 2 and 3 arrive and wait.
	b.Push(2, p(2), t0)
	b.Push(3, p(3), t0)
	if got := b.Flush(t0.Add(40 * time.Millisecond)); len(got) != 0 {
		t.Fatalf("not yet overdue, emitted %v", order(got))
	}
	// Past the hold timeout: skip the lost gap (1) and release 2,3.
	eq(t, b.Flush(t0.Add(60*time.Millisecond)), 2, 3)
	if b.Pending() != 0 {
		t.Fatalf("buffer should drain on timeout, have %d", b.Pending())
	}
	// A late-arriving 1 is now old and dropped (already skipped).
	if got := b.Push(1, p(1), t0.Add(70*time.Millisecond)); len(got) != 0 {
		t.Fatalf("late seq 1 should drop, emitted %v", order(got))
	}
}

func TestDepthBoundForcesDelivery(t *testing.T) {
	b := New(0, 8, time.Hour) // tiny depth, effectively no timeout
	now := time.Unix(0, 0)
	eq(t, b.Push(0, p(0), now), 0) // next=1
	// seq 1 lost; pile up 2..9 (8 packets) -> hits depth bound, skips to 2.
	var last [][]byte
	for s := uint32(2); s <= 9; s++ {
		last = b.Push(s, p(s), now)
	}
	if len(last) == 0 {
		t.Fatalf("depth bound should have forced delivery")
	}
	eq(t, last, 2, 3, 4, 5, 6, 7, 8, 9)
	if b.Pending() != 0 {
		t.Fatalf("should have drained, have %d", b.Pending())
	}
}

func TestSequenceWrap(t *testing.T) {
	start := uint32(0xFFFFFFFE)
	b := New(start, 64, 50*time.Millisecond)
	now := time.Unix(0, 0)
	eq(t, b.Push(start, p(start&0xff), now), byte(start&0xff)) // next = 0xFFFFFFFE
	eq(t, b.Push(0xFFFFFFFF, p(0xFF), now), 0xFF)
	eq(t, b.Push(0, p(0), now), 0) // wrapped, contiguous
	eq(t, b.Push(1, p(1), now), 1)
	// Reorder across the wrap boundary.
	if got := b.Push(3, p(3), now); len(got) != 0 {
		t.Fatalf("seq 3 should hold, emitted %v", order(got))
	}
	eq(t, b.Push(2, p(2), now), 2, 3)
}

func TestResetReanchors(t *testing.T) {
	b := New(0, 64, 50*time.Millisecond)
	now := time.Unix(0, 0)
	eq(t, b.Push(0, p(0), now), 0)
	eq(t, b.Push(1, p(1), now), 1)
	b.Reset() // session re-handshook: peer's seq restarts at 0
	eq(t, b.Push(0, p(0), now), 0)
	eq(t, b.Push(1, p(1), now), 1)
	if b.Pending() != 0 {
		t.Fatalf("reset buffer should be clean, have %d", b.Pending())
	}
}

func TestFlushNoopWhenEmpty(t *testing.T) {
	b := New(0, 64, 50*time.Millisecond)
	if got := b.Flush(time.Unix(100, 0)); got != nil {
		t.Fatalf("empty buffer flush should be nil, got %v", order(got))
	}
}
