// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"math"
	"math/rand"
	"testing"
	"time"
)

// simulateResidual measures what ResidualLoss claims, by brute force rather than
// by the same formula: independent erasures, and a generation delivers all its
// sources iff it lost no more than r of its k+r symbols.
func simulateResidual(p float64, k, r, gens int, seed int64) float64 {
	rng := rand.New(rand.NewSource(seed))
	lost := 0
	for g := 0; g < gens; g++ {
		lostSrc, lostAll := 0, 0
		for i := 0; i < k+r; i++ {
			if rng.Float64() < p {
				lostAll++
				if i < k {
					lostSrc++
				}
			}
		}
		if lostAll > r {
			lost += lostSrc
		}
	}
	return float64(lost) / float64(gens*k)
}

func TestResidualLossMatchesSimulation(t *testing.T) {
	for _, c := range []struct {
		p    float64
		k, r int
	}{
		{0.06, 12, 1}, {0.08, 12, 2}, {0.12, 16, 3}, {0.20, 4, 1},
	} {
		model := ResidualLoss(c.p, c.k, c.r)
		sim := simulateResidual(c.p, c.k, c.r, 300000, int64(c.k*100+c.r))
		if rel := math.Abs(sim-model) / model; rel > 0.03 {
			t.Errorf("p=%.2f k=%d r=%d: model %.5f vs simulation %.5f (%.1f%% apart)",
				c.p, c.k, c.r, model, sim, 100*rel)
		}
	}
}

func TestRepairsForMeetsTargetWithTheFewestRepairs(t *testing.T) {
	const target = 1e-3
	for _, p := range []float64{0, 0.001, 0.02, 0.06, 0.08, 0.12, 0.25} {
		for _, k := range []int{1, 2, 4, 8, 12, 16, 32} {
			r := RepairsFor(p, k, target, 1, 64)
			if got := ResidualLoss(p, k, r); got > target && r < 64 {
				t.Errorf("p=%.3f k=%d: r=%d leaves %.5f above the target", p, k, r, got)
			}
			if r > 1 && ResidualLoss(p, k, r-1) <= target {
				t.Errorf("p=%.3f k=%d: r=%d is not the fewest; r-1 already meets the target", p, k, r)
			}
		}
	}
	if r := RepairsFor(0.5, 16, target, 1, 4); r != 4 {
		t.Errorf("unreachable target: r=%d, want the cap 4", r)
	}
	if r := RepairsFor(0, 16, target, 3, 16); r != 3 {
		t.Errorf("clean path: r=%d, want the floor 3", r)
	}
}

// On a bursty path the generations that lose sources are the ones that lose their
// repair too. An estimate that skips every generation whose repair never arrived
// therefore skips the worst ones and reads low. Here the repair survives only in
// generations that lost fewer than two sources, so skipping repair-less
// generations would put the estimate near 5.9% against a true 10%.
func TestDecoderLossCountsGenerationsWhoseRepairWasLost(t *testing.T) {
	const k, gens, loss = 8, 3000, 0.10
	rng := rand.New(rand.NewSource(3))
	enc := NewEncoder()
	dec := NewDecoder(0)
	for g := 0; g < gens; g++ {
		lost := make([]bool, k)
		lostCount := 0
		for i := range lost {
			if rng.Float64() < loss {
				lost[i] = true
				lostCount++
			}
		}
		for i := 0; i < k; i++ {
			payload := []byte{byte(g), byte(g >> 8), byte(i), 0xA5}
			gen, idx := enc.AddSource(payload)
			if !lost[i] {
				dec.AddSource(gen, idx, payload)
			}
		}
		metas, coded := enc.Seal(1)
		if lostCount < 2 {
			dec.AddRepair(metas[0], coded[0])
		}
	}
	got := dec.Loss()
	if math.Abs(got-loss) > 0.02 {
		t.Fatalf("loss estimate %.4f, want %.2f +/- 0.02 (generations with a lost repair left out?)", got, loss)
	}
}

func TestDecoderLearnsGenerationSizeFromRepairs(t *testing.T) {
	enc := NewEncoder()
	dec := NewDecoder(0)
	if dec.AvgK() != 0 {
		t.Fatal("AvgK before any repair must be 0")
	}
	for g := 0; g < 40; g++ {
		for i := 0; i < 5; i++ {
			payload := []byte{byte(g), byte(i)}
			gen, idx := enc.AddSource(payload)
			dec.AddSource(gen, idx, payload)
		}
		metas, coded := enc.Seal(1)
		dec.AddRepair(metas[0], coded[0])
	}
	if got := dec.AvgK(); math.Abs(got-5) > 0.01 {
		t.Fatalf("AvgK = %.3f, want 5", got)
	}
}

// A flush timer that closes a two-source remnant after every three full
// generations leaves 96% of sources in full generations. The size redundancy is
// sized for must reflect that, not the plain mean of 12.5 sources.
func TestDecoderWeighsGenerationSizeBySource(t *testing.T) {
	enc := NewEncoder()
	dec := NewDecoder(0)
	if dec.SourceK() != 0 {
		t.Fatal("SourceK before any repair must be 0")
	}
	for round := 0; round < 100; round++ {
		for _, k := range []int{16, 16, 16, 2} {
			for i := 0; i < k; i++ {
				payload := []byte{byte(round), byte(i), 0x5A}
				gen, idx := enc.AddSource(payload)
				dec.AddSource(gen, idx, payload)
			}
			metas, coded := enc.Seal(1)
			dec.AddRepair(metas[0], coded[0])
		}
	}
	if got, want := dec.SourceK(), (3*16.0*16+2*2)/(3*16+2); math.Abs(got-want) > 0.4 {
		t.Fatalf("SourceK = %.2f, want %.2f", got, want)
	}
	if got := dec.AvgK(); math.Abs(got-12.5) > 0.5 {
		t.Fatalf("AvgK = %.2f, want the plain mean 12.5", got)
	}
}

// Over a path that reorders -- or over several paths of different lengths -- a
// generation is often rebuilt from a repair while one of its own sources is
// still on its way. That source was late, not lost, and must not enter the loss
// estimate: counted as lost it made the estimate several times the path's loss,
// and the repairs asked for with it. Here nothing is lost at all: in every
// generation the last two sources arrive after the repairs that replaced them.
func TestDecoderDoesNotCountLateSourcesAsLost(t *testing.T) {
	const k, gens = 6, 400
	enc := NewEncoder()
	dec := NewDecoder(0)
	type late struct {
		gen     uint32
		idx     int
		payload []byte
	}
	var behind []late
	rebuilt := make(map[uint32]bool) // generations the repairs completed before their last sources came
	for g := 0; g < gens; g++ {
		// The sources and repairs of this generation that took the quick path...
		for i := 0; i < k; i++ {
			payload := []byte{byte(g), byte(g >> 8), byte(i), 0x5A}
			gen, idx := enc.AddSource(payload)
			if i < k-2 {
				dec.AddSource(gen, idx, payload)
			} else {
				behind = append(behind, late{gen, idx, payload})
			}
		}
		metas, coded := enc.Seal(2)
		for i := range metas {
			// Two repairs for two missing sources rebuild them, except the one time
			// in a few hundred that their coefficients do not separate the two.
			if out := dec.AddRepair(metas[i], coded[i]); len(out) == 2 {
				rebuilt[metas[i].Gen] = true
			}
		}
		// ...and then the two that took the slow one, a generation behind. One of
		// them twice, as a path may duplicate.
		if g >= 1 {
			for _, l := range behind[:2] {
				if out := dec.AddSource(l.gen, l.idx, l.payload); rebuilt[l.gen] && len(out) != 0 {
					t.Fatalf("a late source of a rebuilt generation was delivered again")
				}
			}
			dec.AddSource(behind[0].gen, behind[0].idx, behind[0].payload)
			behind = behind[2:]
		}
	}
	if len(rebuilt) < gens*9/10 {
		t.Fatalf("only %d of %d generations were rebuilt ahead of their late sources: the test is not testing that", len(rebuilt), gens)
	}
	loss, symbols := dec.LossSample()
	if symbols < k*100 {
		t.Fatalf("the estimate rests on %d symbols: the rebuilt generations were not counted at all", symbols)
	}
	if loss != 0 {
		t.Fatalf("loss estimate %.4f over %d symbols on a path that lost nothing (a third of every generation arrived late)", loss, symbols)
	}
}

// A source that really did not arrive is still loss, when the generation was
// rebuilt without it and then retired.
func TestDecoderCountsWhatARepairReplacedAndNeverCame(t *testing.T) {
	const k, gens = 6, 400
	enc := NewEncoder()
	dec := NewDecoder(0)
	for g := 0; g < gens; g++ {
		for i := 0; i < k; i++ {
			payload := []byte{byte(g), byte(g >> 8), byte(i), 0x5A}
			gen, idx := enc.AddSource(payload)
			if i != 0 {
				dec.AddSource(gen, idx, payload)
			}
		}
		metas, coded := enc.Seal(1)
		dec.AddRepair(metas[0], coded[0])
		// A duplicate of a source that did arrive, after the generation was rebuilt,
		// does not stand in for the one that did not.
		dec.AddSource(metas[0].Gen, 1, []byte{byte(g), byte(g >> 8), 1, 0x5A})
	}
	if loss, symbols := dec.LossSample(); math.Abs(loss-1.0/k) > 0.005 {
		t.Fatalf("loss estimate %.4f over %d symbols; one source in %d never arrived", loss, symbols, k)
	}
}

// A rebuilt generation is counted a little after it was rebuilt: long enough
// for its own sources to arrive by a slower path, and no longer, so that the
// estimate follows the path. A source inside that time counts as arrived; one
// after it was, as far as the estimate goes, lost.
func TestRebuiltGenerationIsCountedAfterItsGrace(t *testing.T) {
	const k = 4
	for _, tc := range []struct {
		name     string
		lateAt   time.Duration // when the missing source turns up, after the rebuild
		wantLoss float64
	}{
		{"its source comes 50 ms later", 50 * time.Millisecond, 0},
		{"its source comes 300 ms later", 300 * time.Millisecond, 1.0 / k},
	} {
		now := time.Unix(1000, 0)
		enc, dec := NewEncoder(), NewDecoder(0)
		dec.now = func() time.Time { return now }
		var missing []byte
		for i := 0; i < k; i++ {
			payload := []byte{byte(i), 0x11, 0x22}
			gen, idx := enc.AddSource(payload)
			if i == 0 {
				missing = payload
				continue
			}
			dec.AddSource(gen, idx, payload)
		}
		metas, coded := enc.Seal(1)
		if out := dec.AddRepair(metas[0], coded[0]); len(out) != 1 {
			t.Fatalf("%s: the repair rebuilt %d sources, want 1", tc.name, len(out))
		}
		if _, symbols := dec.LossSample(); symbols != 0 {
			t.Fatalf("%s: counted %d symbols at the moment of the rebuild", tc.name, symbols)
		}
		// Time passes; other generations keep the decoder working.
		other := uint32(100)
		tick := func(to time.Duration) {
			now = time.Unix(1000, 0).Add(to)
			dec.AddSource(other, 0, []byte{1})
			other++
		}
		if tc.lateAt < lateGrace {
			tick(tc.lateAt)
			dec.AddSource(metas[0].Gen, 0, missing)
			tick(lateGrace - time.Millisecond)
			if _, symbols := dec.LossSample(); symbols != 0 {
				t.Fatalf("%s: counted before the grace had run out", tc.name)
			}
		}
		tick(lateGrace + time.Millisecond)
		if tc.lateAt >= lateGrace {
			tick(tc.lateAt)
			dec.AddSource(metas[0].Gen, 0, missing)
		}
		loss, symbols := dec.LossSample()
		if symbols != k || math.Abs(loss-tc.wantLoss) > 1e-9 {
			t.Fatalf("%s: loss %.3f over %d symbols, want %.3f over %d", tc.name, loss, symbols, tc.wantLoss, k)
		}
	}
}
