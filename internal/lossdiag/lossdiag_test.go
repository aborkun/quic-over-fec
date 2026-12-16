// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package lossdiag

import (
	"math/rand"
	"reflect"
	"testing"
	"time"
)

// feed delivers 0..n-1 to the recorder's wire window, skipping `drop`.
func feed(r *Recorder, n uint64, drop map[uint64]bool) {
	for i := uint64(0); i < n; i++ {
		if drop[i] {
			continue
		}
		r.Wire(i)
	}
	r.Flush()
}

// An instrument is only worth the numbers it prints if a known input produces
// the known answer. These cases are ground truth: the loss pattern is chosen,
// not observed, so any disagreement is the recorder's fault.
func TestWireLossAgainstKnownPatterns(t *testing.T) {
	cases := []struct {
		name       string
		n          uint64
		drop       []uint64
		wantLost   uint64
		wantBursts map[int]uint64
	}{
		{"clean", 500, nil, 0, map[int]uint64{}},
		{"three isolated", 500, []uint64{50, 120, 300}, 3, map[int]uint64{1: 3}},
		{"one burst of three", 500, []uint64{100, 101, 102}, 3, map[int]uint64{3: 1}},
		{
			"mixed singles and bursts", 500,
			[]uint64{10, 40, 41, 42, 43, 90, 200, 201},
			8, map[int]uint64{1: 2, 2: 1, 4: 1},
		},
		{"adjacent bursts separated by one", 500, []uint64{10, 11, 13, 14}, 4, map[int]uint64{2: 2}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			drop := make(map[uint64]bool, len(tc.drop))
			for _, d := range tc.drop {
				drop[d] = true
			}
			r := New()
			feed(r, tc.n, drop)
			s := r.Snapshot()
			if s.WireLost != tc.wantLost {
				t.Errorf("lost = %d, want %d", s.WireLost, tc.wantLost)
			}
			if s.WireDelivered != tc.n-tc.wantLost {
				t.Errorf("delivered = %d, want %d", s.WireDelivered, tc.n-tc.wantLost)
			}
			if !reflect.DeepEqual(s.WireBursts, tc.wantBursts) {
				t.Errorf("bursts = %v, want %v", s.WireBursts, tc.wantBursts)
			}
		})
	}
}

// This transport runs over paths that reorder, and resequences on purpose. If
// reordering registered as loss the whole diagnosis would be fiction, so pure
// reordering must produce exactly zero loss.
func TestReorderingIsNotLoss(t *testing.T) {
	for _, depth := range []int{2, 16, 200} {
		r := New()
		seqs := make([]uint64, 3000)
		for i := range seqs {
			seqs[i] = uint64(i)
		}
		rng := rand.New(rand.NewSource(int64(depth)))
		// Shuffle within a sliding span, which is what a reordering path does.
		for i := 0; i < len(seqs)-depth; i++ {
			j := i + rng.Intn(depth)
			seqs[i], seqs[j] = seqs[j], seqs[i]
		}
		for _, s := range seqs {
			r.Wire(s)
		}
		r.Flush()
		s := r.Snapshot()
		if s.WireLost != 0 {
			t.Errorf("depth %d: counted %d lost on a reordered-but-complete stream (bursts %v)",
				depth, s.WireLost, s.WireBursts)
		}
		if s.WireDelivered != uint64(len(seqs)) {
			t.Errorf("depth %d: delivered %d, want %d", depth, s.WireDelivered, len(seqs))
		}
	}
}

// Reordering on top of real loss must still yield the real loss.
func TestReorderingPlusLossCountsOnlyTheLoss(t *testing.T) {
	r := New()
	drop := map[uint64]bool{}
	for _, d := range []uint64{100, 101, 102, 500, 900, 901} {
		drop[d] = true
	}
	var seqs []uint64
	for i := uint64(0); i < 2000; i++ {
		if !drop[i] {
			seqs = append(seqs, i)
		}
	}
	rng := rand.New(rand.NewSource(7))
	for i := 0; i < len(seqs)-8; i++ { // local shuffle, depth 8
		j := i + rng.Intn(8)
		seqs[i], seqs[j] = seqs[j], seqs[i]
	}
	for _, s := range seqs {
		r.Wire(s)
	}
	r.Flush()
	s := r.Snapshot()
	if s.WireLost != 6 {
		t.Fatalf("lost = %d, want 6 (bursts %v)", s.WireLost, s.WireBursts)
	}
	want := map[int]uint64{1: 1, 2: 1, 3: 1}
	if !reflect.DeepEqual(s.WireBursts, want) {
		t.Fatalf("bursts = %v, want %v", s.WireBursts, want)
	}
}

// A counter that jumps by more than the whole window is a peer restart, not a
// channel that swallowed a million packets. Charging it to the channel would
// make every re-handshake look like catastrophic loss.
func TestSequenceDiscontinuityIsNotChargedAsLoss(t *testing.T) {
	r := New()
	for i := uint64(0); i < 200; i++ {
		r.Wire(i)
	}
	for i := uint64(9_000_000); i < 9_000_200; i++ {
		r.Wire(i)
	}
	r.Flush()
	s := r.Snapshot()
	if s.WireLost != 0 {
		t.Errorf("lost = %d, want 0 across a discontinuity", s.WireLost)
	}
	if s.WireResets == 0 {
		t.Error("the discontinuity was not recorded as a session reset")
	}
	if s.WireDelivered != 400 {
		t.Errorf("delivered = %d, want 400", s.WireDelivered)
	}
}

// Residual loss is classified so the fix is obvious: a datagram nothing of which
// arrived is a plain loss, while one whose other fragments did arrive means a
// split datagram was undone by a single missing piece.
func TestResidualLossSeparatesWholeFromSplit(t *testing.T) {
	r := New()
	for i := uint32(0); i < 100; i++ {
		switch i {
		case 30: // a split datagram: one fragment seen, never completed
			r.Frag(i)
		case 60: // lost outright, nothing of it ever seen
		default:
			r.App(i)
		}
	}
	r.Flush()
	s := r.Snapshot()
	if s.AppLost != 2 {
		t.Fatalf("residual lost = %d, want 2", s.AppLost)
	}
	if s.AppLostSplit != 1 || s.AppLostWhole != 1 {
		t.Fatalf("split/whole = %d/%d, want 1/1", s.AppLostSplit, s.AppLostWhole)
	}
}

func TestGenerationOutcomesAreBucketed(t *testing.T) {
	r := New()
	r.Generation(GenOutcome{K: 16, Sources: 16, Solved: true})
	r.Generation(GenOutcome{K: 16, Sources: 15, Repairs: 1, Solved: true, Recovered: true, Age: 30 * time.Millisecond})
	r.Generation(GenOutcome{K: 16, Sources: 13, Repairs: 1, Solved: false}) // short by 2
	r.Generation(GenOutcome{K: 16, Sources: 10, Repairs: 1, Solved: false}) // short by 5
	s := r.Snapshot()
	if s.GenTotal != 4 || s.GenClean != 1 || s.GenRecovered != 1 || s.GenFailed != 2 {
		t.Fatalf("gen totals = %d/%d/%d/%d, want 4/1/1/2",
			s.GenTotal, s.GenClean, s.GenRecovered, s.GenFailed)
	}
	if want := (map[int]uint64{2: 1, 5: 1}); !reflect.DeepEqual(s.Shortfall, want) {
		t.Fatalf("shortfall = %v, want %v", s.Shortfall, want)
	}
	if s.RecovAgeMax != 30*time.Millisecond {
		t.Fatalf("recovery age max = %v, want 30ms", s.RecovAgeMax)
	}
}

// Rendering must not panic on an empty recorder (the flag can be on for a run
// that never sees a packet).
func TestRenderEmpty(t *testing.T) {
	if got := New().Snapshot().Render(); got == "" {
		t.Fatal("empty render")
	}
}
