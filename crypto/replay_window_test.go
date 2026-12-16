// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package crypto

import (
	"errors"
	"math/rand"
	"testing"
)

// referenceWindow states the replay rule as plainly as possible: remember every
// counter ever accepted, refuse anything older than the window. It is slow and
// unbounded, which is the point — it is obviously right, and the ring is checked
// against it verdict by verdict.
type referenceWindow struct {
	init bool
	last uint64
	seen map[uint64]bool
}

func (r *referenceWindow) admit(ctr uint64) replayVerdict {
	if r.seen == nil {
		r.seen = map[uint64]bool{}
	}
	switch {
	case !r.init:
		r.init, r.last = true, ctr
	case ctr > r.last:
		r.last = ctr
	case r.last-ctr >= replayWindowSize:
		return replayTooOld
	case r.seen[ctr]:
		return replayDuplicate
	}
	r.seen[ctr] = true
	return replayAccepted
}

func TestRingWindowMatchesReferenceOnHostileStreams(t *testing.T) {
	for seed := int64(1); seed <= 6; seed++ {
		rng := rand.New(rand.NewSource(seed))
		var ring replayWindow
		var ref referenceWindow
		base := uint64(rng.Intn(1 << 20))
		var hist []uint64
		for step := 0; step < 60000; step++ {
			var ctr uint64
			switch k := rng.Intn(100); {
			case k < 55: // mostly in order
				base += uint64(1 + rng.Intn(3))
				ctr = base
			case k < 80: // reordered anywhere up to well past the window
				back := uint64(rng.Intn(int(replayWindowSize) + 2000))
				if back > base {
					back = base
				}
				ctr = base - back
			case k < 92 && len(hist) > 0: // an exact replay of something already sent
				ctr = hist[rng.Intn(len(hist))]
			case k < 97: // a forward jump, sometimes larger than the whole ring
				base += uint64(rng.Intn(3 * int(replayWindowSize)))
				ctr = base
			default: // the boundary itself
				if base >= replayWindowSize {
					ctr = base - replayWindowSize + uint64(rng.Intn(2))
				} else {
					ctr = base
				}
			}
			if len(hist) < 4096 {
				hist = append(hist, ctr)
			} else {
				hist[rng.Intn(len(hist))] = ctr
			}
			got, want := ring.admit(ctr), ref.admit(ctr)
			if got != want {
				t.Fatalf("seed %d step %d: admit(%d) = %v, reference says %v (head %d)",
					seed, step, ctr, got, want, ref.last)
			}
		}
	}
}

// The case that motivated the change: a genuine packet reordered far deeper
// than 64 counters must still be admitted exactly once.
func TestRingWindowAdmitsDeepReorderOnce(t *testing.T) {
	var w replayWindow
	for c := uint64(0); c <= 5000; c++ {
		if c == 10 {
			continue // arrives last, 4990 counters late
		}
		if w.admit(c) != replayAccepted {
			t.Fatalf("in-order counter %d refused", c)
		}
	}
	if v := w.admit(10); v != replayAccepted {
		t.Fatalf("counter 4990 behind the head: %v, want accepted", v)
	}
	if v := w.admit(10); v != replayDuplicate {
		t.Fatalf("second copy: %v, want duplicate", v)
	}
}

func TestRingWindowBoundary(t *testing.T) {
	var w replayWindow
	head := uint64(3 * replayWindowSize)
	w.admit(head)
	if v := w.admit(head - (replayWindowSize - 1)); v != replayAccepted {
		t.Fatalf("oldest counter inside the window: %v, want accepted", v)
	}
	if v := w.admit(head - replayWindowSize); v != replayTooOld {
		t.Fatalf("first counter outside the window: %v, want too-old", v)
	}
}

// A too-old refusal must still read as a replay to existing callers.
func TestErrReplayTooOldWrapsErrReplay(t *testing.T) {
	if !errors.Is(ErrReplayTooOld, ErrReplay) {
		t.Fatal("ErrReplayTooOld does not wrap ErrReplay")
	}
	if errors.Is(ErrReplay, ErrReplayTooOld) {
		t.Fatal("a plain duplicate must not read as too-old")
	}
}
