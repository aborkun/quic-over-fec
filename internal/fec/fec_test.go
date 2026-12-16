// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"bytes"
	"math/rand"
	"testing"
)

func TestGFInverse(t *testing.T) {
	for a := 1; a < 256; a++ {
		if got := gmul(byte(a), ginv(byte(a))); got != 1 {
			t.Fatalf("%d * inv(%d) = %d, want 1", a, a, got)
		}
	}
}

// event is either a source (idx) or a repair (r).
type event struct {
	isRepair bool
	n        int
}

func TestEncodeDecodeRandomAndBurstLoss(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for trial := 0; trial < 3000; trial++ {
		k := 1 + rng.Intn(16)
		maxLen := 200
		if trial%3 == 0 {
			maxLen = 1300 // exercise bulk-sized symbols too
		}
		srcs := make([][]byte, k)
		for i := range srcs {
			srcs[i] = make([]byte, 1+rng.Intn(maxLen))
			rng.Read(srcs[i])
		}

		enc := NewEncoder()
		for _, s := range srcs {
			enc.AddSource(s)
		}
		loss := rng.Intn(k + 1) // lose 0..k sources
		repairs := loss + 2     // enough repairs to recover, with slack for independence
		metas, coded := enc.Seal(repairs)

		lost := make(map[int]bool)
		if loss > 0 {
			if rng.Intn(2) == 0 { // burst loss
				start := rng.Intn(k)
				for j := 0; j < loss && start+j < k; j++ {
					lost[start+j] = true
				}
			} else { // scattered loss
				for len(lost) < loss {
					lost[rng.Intn(k)] = true
				}
			}
		}

		// Deliver surviving sources and all repairs, in random order.
		var events []event
		for i := 0; i < k; i++ {
			if !lost[i] {
				events = append(events, event{false, i})
			}
		}
		for r := range metas {
			events = append(events, event{true, r})
		}
		rng.Shuffle(len(events), func(a, b int) { events[a], events[b] = events[b], events[a] })

		got := make(map[int][]byte)
		dec := NewDecoder(0)
		for _, ev := range events {
			var rec []Recovered
			if ev.isRepair {
				rec = dec.AddRepair(metas[ev.n], coded[ev.n])
			} else {
				rec = dec.AddSource(0, ev.n, srcs[ev.n])
			}
			for _, r := range rec {
				got[r.Idx] = r.Payload
			}
		}

		for i := 0; i < k; i++ {
			if !bytes.Equal(got[i], srcs[i]) {
				t.Fatalf("trial %d (k=%d loss=%d): source %d not recovered (got %d B, want %d B)",
					trial, k, loss, i, len(got[i]), len(srcs[i]))
			}
		}
	}
}

// All sources lost; recovery must come purely from repairs.
func TestRecoverFromRepairsOnly(t *testing.T) {
	rng := rand.New(rand.NewSource(99))
	const k = 10
	srcs := make([][]byte, k)
	enc := NewEncoder()
	for i := range srcs {
		srcs[i] = make([]byte, 1+rng.Intn(300))
		rng.Read(srcs[i])
		enc.AddSource(srcs[i])
	}
	metas, coded := enc.Seal(k + 2) // every source lost -> need >= k repairs

	got := make(map[int][]byte)
	dec := NewDecoder(0)
	for r := range metas {
		for _, rec := range dec.AddRepair(metas[r], coded[r]) {
			got[rec.Idx] = rec.Payload
		}
	}
	for i := 0; i < k; i++ {
		if !bytes.Equal(got[i], srcs[i]) {
			t.Fatalf("source %d not recovered from repairs alone", i)
		}
	}
}

// Too few repairs: the decoder must not crash or emit wrong data.
func TestUnrecoverableIsSafe(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	const k = 8
	srcs := make([][]byte, k)
	enc := NewEncoder()
	for i := range srcs {
		srcs[i] = make([]byte, 1+rng.Intn(100))
		rng.Read(srcs[i])
		enc.AddSource(srcs[i])
	}
	metas, coded := enc.Seal(1) // 1 repair, but we will lose 3 sources -> unrecoverable

	dec := NewDecoder(0)
	delivered := make(map[int]bool)
	for i := 3; i < k; i++ { // deliver sources 3..k-1 (lose 0,1,2)
		for _, r := range dec.AddSource(0, i, srcs[i]) {
			delivered[r.Idx] = true
		}
	}
	for _, r := range dec.AddRepair(metas[0], coded[0]) {
		delivered[r.Idx] = true
	}
	for i := 0; i < 3; i++ { // unrecoverable -> must not be (wrongly) delivered
		if delivered[i] {
			t.Fatalf("lost source %d wrongly delivered with insufficient repairs", i)
		}
	}
	for i := 3; i < k; i++ { // received ones must be delivered
		if !delivered[i] {
			t.Fatalf("received source %d not delivered", i)
		}
	}
}

// A peer that tags a source with an index beyond the generation's declared k (or
// beyond any plausible generation) must never panic the decoder when it solves.
func TestDecoderRejectsOutOfRangeIndex(t *testing.T) {
	dec := NewDecoder(0)
	// Source arrives before any repair with a wild index; a later repair fixes k
	// small. trySolve must not index row[99] out of range.
	dec.AddSource(0, 99, []byte("x"))
	for _, r := range dec.AddRepair(RepairMeta{Gen: 0, K: 3, E: 10, Seed: 12345}, make([]byte, 10)) {
		if r.Idx < 0 || r.Idx >= 3 {
			t.Fatalf("decoder emitted out-of-range idx %d", r.Idx)
		}
	}
	// A source beyond k once k is known is dropped silently.
	dec.AddSource(0, 50, []byte("y"))
	// An index past the hard cap is rejected outright (no map bloat).
	if got := dec.AddSource(1, MaxGenK+5, []byte("z")); got != nil {
		t.Fatalf("source past MaxGenK should be dropped, got %v", got)
	}
}

// Repairs whose K/E disagree within a generation, or whose coded length does not
// match E, or whose dimensions are implausible, must be rejected rather than
// panic in solve.
func TestDecoderRejectsInconsistentRepairDims(t *testing.T) {
	dec := NewDecoder(0)
	dec.AddRepair(RepairMeta{Gen: 1, K: 3, E: 10, Seed: 1}, make([]byte, 10))           // establishes k=3,e=10
	dec.AddRepair(RepairMeta{Gen: 1, K: 3, E: 20, Seed: 2}, make([]byte, 20))           // inconsistent e -> dropped
	dec.AddRepair(RepairMeta{Gen: 1, K: 3, E: 10, Seed: 3}, make([]byte, 5))            // coded len != E -> dropped
	dec.AddRepair(RepairMeta{Gen: 2, K: MaxGenK + 1, E: 10, Seed: 4}, make([]byte, 10)) // k too large -> dropped
	dec.AddRepair(RepairMeta{Gen: 3, K: 0, E: 10, Seed: 5}, make([]byte, 10))           // k=0 -> dropped
}

func TestDecoderDeduplicatesAndBoundsRepairs(t *testing.T) {
	dec := NewDecoder(0)
	meta := RepairMeta{Gen: 7, K: 4, E: 8, Seed: 11}
	coded := make([]byte, meta.E)
	dec.AddRepair(meta, coded)
	for i := 0; i < 100; i++ {
		dec.AddRepair(meta, coded)
	}
	gs := dec.gens[meta.Gen]
	if len(gs.repairs) != 1 || len(gs.repairIDs) != 1 {
		t.Fatalf("duplicate equation grew state to repairs=%d ids=%d, want 1/1", len(gs.repairs), len(gs.repairIDs))
	}

	max := int(meta.K) + 8
	gs.repairs = make([]repairRow, max) // model a full-rank-resistant generation
	meta.Seed = 99
	dec.AddRepair(meta, coded)
	if len(gs.repairs) != max {
		t.Fatalf("repair state grew past cap: got %d, want %d", len(gs.repairs), max)
	}
}
