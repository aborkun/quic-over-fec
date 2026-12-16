// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"bytes"
	"math/rand"
	"testing"
	"time"
)

// makeSources returns k random payloads of 1..maxLen bytes.
func makeSources(rng *rand.Rand, k, maxLen int) [][]byte {
	srcs := make([][]byte, k)
	for i := range srcs {
		srcs[i] = make([]byte, 1+rng.Intn(maxLen))
		rng.Read(srcs[i])
	}
	return srcs
}

// A receiver left two symbols short by the first-shot repair is completed by fresh
// repairs for exactly that generation, and only the lost sources are rebuilt.
func TestMoreRepairsCompleteAGenerationLeftShort(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	const k = 10
	srcs := makeSources(rng, k, 300)
	enc := NewEncoder()
	enc.SetRetention(8, 1<<20, 0)
	for _, s := range srcs {
		enc.AddSource(s)
	}
	metas, coded := enc.Seal(1)

	dec := NewDecoder(0)
	got := map[int][]byte{}
	lost := map[int]bool{2: true, 5: true, 7: true}
	for i, s := range srcs {
		if !lost[i] {
			for _, r := range dec.AddSource(0, i, s) {
				got[r.Idx] = r.Payload
			}
		}
	}
	for _, r := range dec.AddRepair(metas[0], coded[0]) {
		got[r.Idx] = r.Payload
	}
	sf := dec.Shortfalls(8)
	if len(sf) != 1 || sf[0].Gen != 0 || sf[0].Have != k-2 || sf[0].K != k || sf[0].Unseen {
		t.Fatalf("shortfalls = %+v, want generation 0 holding %d of %d", sf, k-2, k)
	}

	more, moreCoded := enc.MoreRepairs(0, sf[0].K-sf[0].Have)
	if len(more) != 2 {
		t.Fatalf("MoreRepairs gave %d repairs, want 2", len(more))
	}
	for i, m := range more {
		if m.Seed == metas[0].Seed {
			t.Fatalf("fresh repair %d reuses the first repair's seed", i)
		}
		for _, r := range dec.AddRepair(m, moreCoded[i]) {
			if !r.Reconstructed || !lost[r.Idx] {
				t.Fatalf("emitted idx %d (reconstructed=%v): only the lost sources should be rebuilt", r.Idx, r.Reconstructed)
			}
			got[r.Idx] = r.Payload
		}
	}
	for i, s := range srcs {
		if !bytes.Equal(got[i], s) {
			t.Fatalf("source %d not delivered intact", i)
		}
	}
	if sf := dec.Shortfalls(8); len(sf) != 0 {
		t.Fatalf("a decoded generation is still listed short: %+v", sf)
	}
}

func TestMoreRepairsNeverRepeatASeedAndStopAtTheDecoderCap(t *testing.T) {
	const k = 4
	enc := NewEncoder()
	enc.SetRetention(4, 0, 0)
	for i := 0; i < k; i++ {
		enc.AddSource([]byte{byte(i), 1, 2, 3})
	}
	first, _ := enc.Seal(2)
	more, _ := enc.MoreRepairs(0, 100)
	if len(more) != k+8-2 {
		t.Fatalf("MoreRepairs gave %d, want %d (k+8 in all, 2 already sent)", len(more), k+8-2)
	}
	seeds := map[uint32]bool{}
	for _, m := range append(first, more...) {
		if seeds[m.Seed] {
			t.Fatalf("seed %d produced twice", m.Seed)
		}
		seeds[m.Seed] = true
	}
	if extra, _ := enc.MoreRepairs(0, 1); extra != nil {
		t.Fatalf("MoreRepairs past the cap gave %d repairs", len(extra))
	}
}

// A kept generation's sources must survive the next generation reusing the
// encoder's buffers, and generations leave retention by count and by bytes.
func TestMoreRepairsOnlyForKeptGenerations(t *testing.T) {
	rng := rand.New(rand.NewSource(9))
	enc := NewEncoder()
	enc.SetRetention(2, 0, 0)
	var gens [][][]byte
	for g := 0; g < 3; g++ {
		srcs := makeSources(rng, 4, 100)
		for _, s := range srcs {
			enc.AddSource(s)
		}
		enc.Seal(0)
		gens = append(gens, srcs)
	}
	if m, _ := enc.MoreRepairs(0, 1); m != nil {
		t.Fatal("generation 0 fell out of a two-generation retention but still answered")
	}
	metas, coded := enc.MoreRepairs(1, 6) // every source lost: fresh repairs alone must rebuild it
	dec := NewDecoder(0)
	got := map[int][]byte{}
	for i := range metas {
		for _, r := range dec.AddRepair(metas[i], coded[i]) {
			got[r.Idx] = r.Payload
		}
	}
	for i, s := range gens[1] {
		if !bytes.Equal(got[i], s) {
			t.Fatalf("generation 1 source %d not rebuilt from fresh repairs", i)
		}
	}

	byBytes := NewEncoder()
	byBytes.SetRetention(100, 50, 0)
	for g := 0; g < 3; g++ {
		byBytes.AddSource(make([]byte, 20))
		byBytes.AddSource(make([]byte, 20))
		byBytes.Seal(0)
	}
	if m, _ := byBytes.MoreRepairs(1, 1); m != nil {
		t.Fatal("a 50-byte budget kept two 40-byte generations")
	}
	if m, _ := byBytes.MoreRepairs(2, 1); m == nil {
		t.Fatal("the newest generation should still be kept")
	}

	if m, _ := NewEncoder().MoreRepairs(0, 1); m != nil {
		t.Fatal("an encoder without retention answered MoreRepairs")
	}
}

// A generation already given up on must stay given up on: a late repair for it
// must neither deliver its datagram a second time nor charge it to the loss
// estimate again.
func TestDecoderDropsLateRepairsOfRetiredGenerations(t *testing.T) {
	enc := NewEncoder()
	dec := NewDecoder(4)
	var lateMeta RepairMeta
	var lateCoded []byte
	add := func(g int, holdRepair bool) {
		payload := []byte{byte(g), 0xEE}
		gen, idx := enc.AddSource(payload)
		dec.AddSource(gen, idx, payload)
		metas, coded := enc.Seal(1)
		if holdRepair {
			lateMeta, lateCoded = metas[0], coded[0]
			return
		}
		dec.AddRepair(metas[0], coded[0])
	}
	add(0, true)
	for g := 1; g < 8; g++ {
		add(g, false)
	}
	before, _ := dec.LossSample()
	if got := dec.AddRepair(lateMeta, lateCoded); got != nil {
		t.Fatalf("a late repair for a retired generation delivered %d datagrams again", len(got))
	}
	for g := 8; g < 20; g++ {
		add(g, false)
	}
	if after, _ := dec.LossSample(); after != before {
		t.Fatalf("loss estimate moved from %.4f to %.4f on a late repair", before, after)
	}
}

// Opening a generation for a repair that turns out to be malformed used to retire
// the oldest live generation, whose own repair then had nothing to complete.
func TestDecoderRejectsBadRepairWithoutRetiringALiveGeneration(t *testing.T) {
	enc := NewEncoder()
	srcs := [][]byte{[]byte("alpha"), []byte("bravo")}
	for _, s := range srcs {
		enc.AddSource(s)
	}
	metas, coded := enc.Seal(1)
	dec := NewDecoder(2)
	dec.AddSource(0, 0, srcs[0]) // source 1 is lost
	dec.AddSource(1, 0, []byte("next"))
	dec.AddRepair(RepairMeta{Gen: 99, K: 0, E: 4, Seed: 1}, make([]byte, 4)) // malformed: k = 0
	var rebuilt []byte
	for _, r := range dec.AddRepair(metas[0], coded[0]) {
		if r.Idx == 1 {
			rebuilt = r.Payload
		}
	}
	if !bytes.Equal(rebuilt, srcs[1]) {
		t.Fatal("a malformed repair for another generation cost generation 0 its recovery")
	}
}

func TestDecoderRetiresGenerationsByAge(t *testing.T) {
	clock := time.Unix(1000, 0)
	dec := NewDecoder(0)
	dec.now = func() time.Time { return clock }
	dec.SetRetention(1024, 100*time.Millisecond)

	enc := NewEncoder()
	for i := 0; i < 3; i++ {
		enc.AddSource([]byte{byte(i), 7})
	}
	metas, coded := enc.Seal(1)
	dec.AddSource(0, 0, []byte{0, 7}) // two of three sources lost

	clock = clock.Add(150 * time.Millisecond)
	dec.Expire()
	if sf := dec.Shortfalls(8); len(sf) != 0 {
		t.Fatalf("a generation past the age limit is still open: %+v", sf)
	}
	if got := dec.AddRepair(metas[0], coded[0]); got != nil {
		t.Fatal("a repair for an expired generation was taken")
	}

	dec.AddSource(1, 0, []byte("x"))
	clock = clock.Add(50 * time.Millisecond)
	dec.Expire()
	sf := dec.Shortfalls(8)
	if len(sf) != 1 || sf[0].Gen != 1 || sf[0].Age != 50*time.Millisecond || sf[0].Idle != 50*time.Millisecond {
		t.Fatalf("shortfalls = %+v, want generation 1 open for 50ms", sf)
	}
}

// Retiring a generation gives up on rebuilding it, not on the sources it still
// receives. A receiver that stalls with a generation half read finds the rest of it
// waiting in its socket, and the first NACK scan after the stall retires that
// generation by age before those sources are read: each must still be delivered,
// once, while its repairs stay dropped.
func TestLateSourcesOfARetiredGenerationAreDeliveredOnce(t *testing.T) {
	clock := time.Unix(3000, 0)
	dec := NewDecoder(0)
	dec.now = func() time.Time { return clock }
	dec.SetRetention(1024, 100*time.Millisecond)
	enc := NewEncoder()

	g0 := [][]byte{[]byte("s0"), []byte("s1"), []byte("s2"), []byte("s3")}
	for _, s := range g0 {
		enc.AddSource(s)
	}
	m0, c0 := enc.Seal(1)
	dec.AddSource(0, 0, g0[0])
	dec.AddSource(0, 1, g0[1])
	clock = clock.Add(150 * time.Millisecond)
	dec.Expire() // the stall: generation 0 retired with two sources still to come
	for i := 2; i < len(g0); i++ {
		got := dec.AddSource(0, i, g0[i])
		if len(got) != 1 || got[0].Idx != i || got[0].Reconstructed || !bytes.Equal(got[0].Payload, g0[i]) {
			t.Fatalf("source %d arriving after its generation was retired: got %+v, want it delivered", i, got)
		}
	}
	for i := range g0 {
		if got := dec.AddSource(0, i, g0[i]); got != nil {
			t.Fatalf("source %d of a retired generation delivered a second time", i)
		}
	}
	if got := dec.AddRepair(m0[0], c0[0]); got != nil {
		t.Fatal("a repair for a retired generation was taken")
	}

	// A generation rebuilt before it was retired has handed up every source, so the
	// original of the rebuilt one turning up late is a duplicate.
	g1 := [][]byte{[]byte("t0"), []byte("t1")}
	for _, s := range g1 {
		enc.AddSource(s)
	}
	m1, c1 := enc.Seal(1)
	dec.AddSource(1, 0, g1[0])
	if got := dec.AddRepair(m1[0], c1[0]); len(got) != 1 || !got[0].Reconstructed || !bytes.Equal(got[0].Payload, g1[1]) {
		t.Fatalf("generation 1's lost source was not rebuilt: %+v", got)
	}
	clock = clock.Add(150 * time.Millisecond)
	dec.Expire()
	if got := dec.AddSource(1, 1, g1[1]); got != nil {
		t.Fatal("the original of a rebuilt source was delivered again after its generation was retired")
	}

	// A generation retired short, once a repair has shown its size, still rejects an
	// index beyond that size.
	g2 := [][]byte{[]byte("u0"), []byte("u1"), []byte("u2")}
	for _, s := range g2 {
		enc.AddSource(s)
	}
	m2, c2 := enc.Seal(1)
	dec.AddSource(2, 0, g2[0])
	dec.AddRepair(m2[0], c2[0]) // two of three symbols: still short
	clock = clock.Add(150 * time.Millisecond)
	dec.Expire()
	if got := dec.AddSource(2, 5, []byte("bogus")); got != nil {
		t.Fatal("a retired generation of three sources accepted source index 5")
	}
	if got := dec.AddSource(2, 2, g2[2]); len(got) != 1 || !bytes.Equal(got[0].Payload, g2[2]) {
		t.Fatalf("source 2 of a retired short generation: got %+v, want it delivered", got)
	}
}

func TestShortfallsListsShortAndUnseenGenerations(t *testing.T) {
	clock := time.Unix(2000, 0)
	dec := NewDecoder(0)
	dec.now = func() time.Time { return clock }
	enc := NewEncoder()

	// Generation 0 arrives whole.
	g0 := [][]byte{[]byte("a0"), []byte("b0")}
	for _, s := range g0 {
		enc.AddSource(s)
	}
	m0, c0 := enc.Seal(1)
	dec.AddSource(0, 0, g0[0])
	dec.AddSource(0, 1, g0[1])
	dec.AddRepair(m0[0], c0[0])

	// Generation 1: two of four sources, 4ms apart, and no repair, so k is unknown.
	for i := 0; i < 4; i++ {
		enc.AddSource([]byte{1, byte(i)})
	}
	enc.Seal(1)
	dec.AddSource(1, 2, []byte{1, 2})
	clock = clock.Add(4 * time.Millisecond)
	dec.AddSource(1, 3, []byte{1, 3})
	clock = clock.Add(6 * time.Millisecond)

	// Generation 2: nothing arrives. Generation 3: one source, its repair 2ms later.
	for i := 0; i < 4; i++ {
		enc.AddSource([]byte{2, byte(i)})
	}
	enc.Seal(1)
	g3 := [][]byte{{3, 0}, {3, 1}, {3, 2}, {3, 3}}
	for _, s := range g3 {
		enc.AddSource(s)
	}
	m3, c3 := enc.Seal(1)
	dec.AddSource(3, 0, g3[0])
	clock = clock.Add(2 * time.Millisecond)
	dec.AddRepair(m3[0], c3[0])
	clock = clock.Add(3 * time.Millisecond)

	want := []Shortfall{
		{Gen: 1, Have: 2, K: 0, Age: 15 * time.Millisecond, Idle: 11 * time.Millisecond},
		{Gen: 2, Unseen: true},
		{Gen: 3, Have: 2, K: 4, Age: 5 * time.Millisecond, Idle: 3 * time.Millisecond},
	}
	got := dec.Shortfalls(8)
	if len(got) != len(want) {
		t.Fatalf("shortfalls = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("shortfall %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if two := dec.Shortfalls(2); len(two) != 2 || two[1].Gen != 2 {
		t.Fatalf("Shortfalls(2) = %+v, want the first two", two)
	}
	if n, ok := dec.Newest(); !ok || n != 3 {
		t.Fatalf("Newest = %d, %v; want 3, true", n, ok)
	}
}

func TestSolvedGenerationReleasesItsSymbols(t *testing.T) {
	enc := NewEncoder()
	srcs := [][]byte{[]byte("one"), []byte("two"), []byte("three")}
	for _, s := range srcs {
		enc.AddSource(s)
	}
	metas, coded := enc.Seal(1)
	dec := NewDecoder(0)
	dec.AddSource(0, 0, srcs[0])
	dec.AddSource(0, 2, srcs[2])
	dec.AddRepair(metas[0], coded[0]) // rebuilds source 1
	gs := dec.gens[0]
	if gs == nil || !gs.solved {
		t.Fatal("generation 0 should be solved")
	}
	if gs.have != nil || gs.repairs != nil {
		t.Fatalf("a solved generation still holds %d sources and %d repairs", len(gs.have), len(gs.repairs))
	}
	if got := dec.AddSource(0, 1, srcs[1]); got != nil {
		t.Fatal("the late original of a rebuilt source was delivered a second time")
	}
}

// A kept generation is worth its memory only while the receiver can still use more
// repairs for it. Past the age limit it is no longer answered, a request for it lets
// go of it, and so does an expiry with nothing sealed to prompt one.
func TestKeptGenerationsAgeOut(t *testing.T) {
	clock := time.Unix(4000, 0)
	enc := NewEncoder()
	enc.now = func() time.Time { return clock }
	enc.SetRetention(100, 0, 100*time.Millisecond)
	seal := func(tag byte) uint32 {
		gen, _ := enc.AddSource([]byte{tag, 1, 2, 3})
		enc.Seal(1)
		return gen
	}
	g0 := seal(0)
	clock = clock.Add(60 * time.Millisecond)
	g1 := seal(1)
	clock = clock.Add(60 * time.Millisecond) // g0 is now 120 ms old, g1 60 ms

	held := enc.KeptBytes()
	if m, _ := enc.MoreRepairs(g0, 1); m != nil {
		t.Fatal("more repairs were made for a generation past the age limit")
	}
	if enc.KeptBytes() >= held {
		t.Fatalf("a request for an aged-out generation left %d bytes kept, as many as before", enc.KeptBytes())
	}
	if _, ok := enc.Kept(g1); !ok {
		t.Fatal("a generation sealed 60 ms ago was dropped under a 100 ms limit")
	}
	if m, _ := enc.MoreRepairs(g1, 1); len(m) != 1 {
		t.Fatalf("a generation within the age limit gave %d repairs, want 1", len(m))
	}

	clock = clock.Add(time.Second)
	if _, ok := enc.Kept(g1); ok {
		t.Fatal("a generation sealed over a second ago is still answerable")
	}
	enc.Expire() // no traffic: expiry alone must let go of the rest
	if b := enc.KeptBytes(); b != 0 {
		t.Fatalf("after an idle second, expiry left %d bytes kept", b)
	}
}

func TestKeptReportsTheSizeOfAKeptGeneration(t *testing.T) {
	enc := NewEncoder()
	enc.SetRetention(1, 0, 0)
	for i := 0; i < 5; i++ {
		enc.AddSource([]byte{byte(i)})
	}
	enc.Seal(1)
	if k, ok := enc.Kept(0); !ok || k != 5 {
		t.Fatalf("Kept(0) = %d, %v; want 5, true", k, ok)
	}
	enc.AddSource([]byte{9})
	enc.Seal(1)
	if _, ok := enc.Kept(0); ok {
		t.Fatal("generation 0 is still kept past a one-generation retention")
	}
}
