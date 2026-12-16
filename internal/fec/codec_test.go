// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"bytes"
	"encoding/hex"
	"math/rand"
	"testing"
)

// Independent shift-and-reduce product, including the 0x11D reduction bit.
func polynomialProduct(a, b byte) byte {
	var p byte
	for b != 0 {
		if b&1 != 0 {
			p ^= a
		}
		carry := a&0x80 != 0
		a <<= 1
		if carry {
			a ^= 0x1d
		}
		b >>= 1
	}
	return p
}

func TestGFVectorEdges(t *testing.T) {
	src := make([]byte, MaxSymE+1)[1:]
	for i := range src {
		src[i] = byte(i)
	}
	for _, n := range []int{0, 1, 2, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 127, 128, 129, 1201, 1300, MaxSymE} {
		dst := bytes.Repeat([]byte{0xa5}, n+4)
		addMul(dst[3:], src[:n], 0x93)
		for i, v := range dst {
			want := byte(0xa5)
			if i >= 3 && i < n+3 {
				want ^= polynomialProduct(src[i-3], 0x93)
			}
			if v != want {
				t.Fatalf("addMul length %d at %d: got %x, want %x", n, i, v, want)
			}
		}
	}
	var scaled [257]byte
	for c := 0; c < 256; c++ {
		copy(scaled[:], src)
		scale(scaled[:], byte(c))
		for i, v := range scaled {
			if want := polynomialProduct(byte(i), byte(c)); v != want || gmul(byte(i), byte(c)) != want {
				t.Fatalf("scale or scalar product wrong at %d * %d", i, c)
			}
		}
	}
}

// Fixed wire vectors catch changes shared by the encoder and decoder. Cross
// a batch boundary and continue the same sequence through HARQ.
func TestRepairWireVectors(t *testing.T) {
	const gen = 0xdeadbeef
	enc := NewEncoder()
	enc.SetRetention(1, 0, 0)
	enc.gen = gen
	for _, src := range [][]byte{nil, []byte("abc"), {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, {0xff, 0}} {
		enc.AddSource(src)
		clear(src)
	}
	metas, coded := enc.Seal(1)
	more, repairs := enc.MoreRepairs(gen, 9)
	metas, coded = append(metas, more...), append(coded, repairs...)
	for _, tc := range []struct {
		r    int
		seed uint32
		hex  string
	}{
		{0, 0x87d0e287, "002937169dc4e6519522d166a215378044f3bf"},
		{1, 0x658aa236, "00efb163d0fdba1ae74769c93494d3738e2ed2"},
		{8, 0x0a71f754, "0092f0cf9924706c4854e0fcd8c4908ca8b4dd"},
		{9, 0x680ad6e2, "00dae03ae32860785048c0d8f0e8a0b890889d"},
	} {
		want := RepairMeta{Gen: gen, K: 4, E: 19, Seed: tc.seed}
		if metas[tc.r] != want || hex.EncodeToString(coded[tc.r]) != tc.hex {
			t.Fatalf("repair %d: got %+v %x, want %+v %s", tc.r, metas[tc.r], coded[tc.r], want, tc.hex)
		}
	}
	for _, c := range coded {
		if cap(c) != len(c) {
			t.Fatal("append could overwrite another repair")
		}
	}
	// Legacy arithmetic-progression repair seeds from pre-rc.2 peers still decode byte-exact.
	dec := NewDecoder(1)
	wantSrc := [][]byte{nil, []byte("abc"), {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, {0xff, 0}}
	var legacyGot int
	for _, tc := range []struct {
		seed uint32
		hex  string
	}{
		{0x9cb8fa40, "00f4ab95c25137f3a2666eaafb3f599dcc08dc"},
		{0x9cb99877, "0095b0d07276439aec35865f29f0c51c6ab311"},
		{0x9cbdebf8, "009b41429abeb5df610b771da3c9c2a8167cee"},
		{0x9cbe8a2f, "00aaf1e0c96d67b7da0ace1e73a3a97914c481"},
	} {
		raw, err := hex.DecodeString(tc.hex)
		if err != nil {
			t.Fatal(err)
		}
		for _, rec := range dec.AddRepair(RepairMeta{Gen: gen, K: 4, E: 19, Seed: tc.seed}, raw) {
			if !bytes.Equal(rec.Payload, wantSrc[rec.Idx]) {
				t.Fatalf("legacy seed decode idx %d: got %x, want %x", rec.Idx, rec.Payload, wantSrc[rec.Idx])
			}
			legacyGot++
		}
	}
	if legacyGot != len(wantSrc) {
		t.Fatalf("legacy arithmetic seeds decoded %d/%d sources", legacyGot, len(wantSrc))
	}
}

// Seeds 1 and 226 yield proportional rows for k=2. The third packet must
// pivot past the dependent row and solve using the unmodified first one.
func TestDependentRepairRetry(t *testing.T) {
	dec := NewDecoder(1)
	add := func(seed uint32, coded []byte) []Recovered {
		out := dec.AddRepair(RepairMeta{K: 2, E: 5, Seed: seed}, coded)
		clear(coded)
		return out
	}
	if add(1, []byte{0, 3, 214, 78, 162}) != nil || add(226, []byte{0, 99, 9, 123, 91}) != nil {
		t.Fatal("dependent repairs solved early")
	}
	out := add(2, []byte{0, 6, 17, 157, 70})
	if len(out) != 2 || string(out[0].Payload) != "one" || string(out[1].Payload) != "two" {
		t.Fatalf("retry after dependent repairs: %+v", out)
	}
}

func TestBulkHighLoss(t *testing.T) {
	const k = 32
	enc, dec := NewEncoder(), NewDecoder(1)
	enc.SetRetention(1, 0, 0)
	var src [k][]byte
	for i := range src {
		src[i] = bytes.Repeat([]byte{byte(i + 1)}, 1200+i*3)
		enc.AddSource(src[i])
	}
	metas, coded := enc.Seal(2 * k)
	if len(metas) != 2*k || len(coded) != 2*k {
		t.Fatal("Seal truncated the initial repair batch")
	}
	if more, _ := enc.MoreRepairs(0, 1); more != nil {
		t.Fatal("HARQ exceeded its cumulative cap")
	}
	// Receive 10 of 32 sources and 22 distinct repairs out of 64. With 21
	// repairs and 10 sources the system is underdetermined; a duplicate repair
	// (metas[63], already delivered at i=15) must not solve it, and the 22nd
	// distinct repair reaches full rank 22 and recovers all 22 missing sources.
	var seen [k]bool
	check := func(out []Recovered) {
		for _, rec := range out {
			if seen[rec.Idx] || !bytes.Equal(rec.Payload, src[rec.Idx]) || rec.Reconstructed != (rec.Idx >= 10) {
				t.Fatalf("wrong or duplicate source %d", rec.Idx)
			}
			seen[rec.Idx] = true
		}
	}
	for i := 0; i < 9; i++ {
		check(dec.AddSource(0, i, src[i]))
	}
	for i := 0; i < 21; i++ {
		r := (i * 17) % len(metas)
		check(dec.AddRepair(metas[r], coded[r]))
	}
	last := dec.AddSource(0, 9, src[9])
	if len(last) != 1 || last[0].Idx != 9 || dec.AddRepair(metas[63], coded[63]) != nil {
		t.Fatal("a deficient system or duplicate repair produced data")
	}
	check(last)
	rLast := (21 * 17) % len(metas)
	check(dec.AddRepair(metas[rLast], coded[rLast])) // raises rank to 22
	for i, ok := range seen {
		if !ok {
			t.Fatalf("missing source %d", i)
		}
	}
}

func TestReusedSymbolsAndLateSources(t *testing.T) {
	enc, dec := NewEncoder(), NewDecoder(1)
	enc.SetRetention(1, 0, 0)
	var held []byte
	for g, k := range []int{3, 32, 8, 1, 65, MaxGenK} {
		var lost []byte
		for i := 0; i < k; i++ {
			payload := bytes.Repeat([]byte{byte(i), byte(g)}, 9)
			if k == 1 {
				payload = nil
			}
			gen, idx := enc.AddSource(payload)
			if i == k-1 {
				lost = payload
				continue
			}
			out := dec.AddSource(gen, idx, payload)
			clear(payload)
			clear(out[0].Payload)
		}
		metas, coded := enc.Seal(1)
		out := dec.AddRepair(metas[0], coded[0])
		clear(coded[0])
		if len(out) != 1 || out[0].Idx != k-1 || !out[0].Reconstructed || !bytes.Equal(out[0].Payload, lost) {
			t.Fatalf("generation %d: wrong recovery %+v", g, out)
		}
		if g == 0 {
			held = out[0].Payload
		}
		if dec.AddSource(uint32(g), k-1, lost) != nil {
			t.Fatal("late original delivered twice")
		}
	}
	if !bytes.Equal(held, bytes.Repeat([]byte{2, 0}, 9)) {
		t.Fatal("a subsequent solve overwrote previously delivered data")
	}
}

func TestCauchyStrictMDS(t *testing.T) {
	rng := rand.New(rand.NewSource(20261215))
	for _, tc := range []struct{ k, r int }{
		{1, 4},
		{4, 12},
		{24, 60},
		{48, 120},
		{64, 160},
	} {
		enc := NewEncoder()
		enc.SetCauchy(true)
		srcs := make([][]byte, tc.k)
		for i := range srcs {
			srcs[i] = make([]byte, 64+rng.Intn(1200))
			rng.Read(srcs[i])
			enc.AddSource(srcs[i])
		}
		metas, coded := enc.Seal(tc.r)
		if len(metas) != tc.r {
			t.Fatalf("k=%d r=%d: got %d repairs", tc.k, tc.r, len(metas))
		}
		for i, m := range metas {
			wantSeed := cauchySeedBit | uint32(tc.k+i)
			if m.Seed != wantSeed {
				t.Fatalf("k=%d r=%d repair %d: seed=%#x want %#x", tc.k, tc.r, i, m.Seed, wantSeed)
			}
		}

		// Test several exact-k subsets (including 0 sources + k repairs, and 1 missing source).
		subsets := []int{0, 1, tc.k / 3, tc.k - 1}
		for _, keepSrc := range subsets {
			if keepSrc > tc.k || tc.k-keepSrc > tc.r {
				continue
			}
			dec := NewDecoder(4)
			dec.SetCauchy(true)
			got := make(map[int][]byte, tc.k)
			srcPerm := rng.Perm(tc.k)
			repPerm := rng.Perm(tc.r)

			for _, idx := range srcPerm[:keepSrc] {
				for _, rec := range dec.AddSource(0, idx, srcs[idx]) {
					got[rec.Idx] = rec.Payload
				}
			}
			needRep := tc.k - keepSrc
			for _, ri := range repPerm[:needRep] {
				for _, rec := range dec.AddRepair(metas[ri], coded[ri]) {
					got[rec.Idx] = rec.Payload
				}
			}
			// Strict MDS: EXACTLY k total symbols MUST solve with zero rank deficiency.
			if len(got) != tc.k {
				t.Fatalf("k=%d r=%d keepSrc=%d: solved %d/%d from exact k symbols (rank deficiency!)",
					tc.k, tc.r, keepSrc, len(got), tc.k)
			}
			for i, want := range srcs {
				if !bytes.Equal(got[i], want) {
					t.Fatalf("k=%d r=%d keepSrc=%d: source %d payload mismatch", tc.k, tc.r, keepSrc, i)
				}
			}
		}
	}
}

func TestCauchyOverflowFallbackAndMalformedSeeds(t *testing.T) {
	const k = 200
	enc := NewEncoder()
	enc.SetCauchy(true)
	enc.SetHighLoss(true)
	enc.SetRetention(4, 0, 0)
	srcs := make([][]byte, k)
	for i := range srcs {
		srcs[i] = []byte{byte(i), byte(i ^ 0x5A), 0xAA, 0x55}
		enc.AddSource(srcs[i])
	}
	// First 56 repairs: r=0..55 -> k+r = 200..255 (Cauchy); r=56..69 -> RLNC fallback (MSB clear).
	metas, coded := enc.Seal(70)
	for i := 0; i < 56; i++ {
		if metas[i].Seed&cauchySeedBit == 0 {
			t.Fatalf("repair %d (k+r=%d) should be Cauchy tagged", i, k+i)
		}
	}
	for i := 56; i < 70; i++ {
		if metas[i].Seed&cauchySeedBit != 0 {
			t.Fatalf("overflow repair %d (k+r=%d) must clear cauchySeedBit, got %#x", i, k+i, metas[i].Seed)
		}
	}

	// Malformed Cauchy seeds must be rejected cleanly without opening a generation.
	dec := NewDecoder(4)
	dec.SetCauchy(true)
	badCoded := make([]byte, metas[0].E)
	for _, bad := range []RepairMeta{
		{Gen: 99, K: 10, E: metas[0].E, Seed: cauchySeedBit | 0},           // x=0 < k=10
		{Gen: 99, K: 10, E: metas[0].E, Seed: cauchySeedBit | 9},           // x=9 < k=10
		{Gen: 99, K: 10, E: metas[0].E, Seed: cauchySeedBit | 0x0100 | 15}, // dirty upper bits
		{Gen: 99, K: 256, E: metas[0].E, Seed: cauchySeedBit | 255},        // k >= 256
	} {
		if out := dec.AddRepair(bad, badCoded); out != nil {
			t.Fatalf("malformed Cauchy repair %+v produced output", bad)
		}
	}
	if _, seen := dec.Newest(); seen {
		t.Fatal("malformed Cauchy repairs must not open a generation")
	}

	// Mixed Cauchy + fallback RLNC repairs decode together seamlessly.
	dec2 := NewDecoder(4)
	dec2.SetCauchy(true)
	got := make(map[int][]byte, k)
	for i := 0; i < k-10; i++ {
		for _, rec := range dec2.AddSource(0, i, srcs[i]) {
			got[rec.Idx] = rec.Payload
		}
	}
	// Feed 5 Cauchy repairs + 6 fallback RLNC repairs (1 extra for RLNC rank margin).
	for _, ri := range []int{0, 10, 20, 30, 55, 56, 57, 58, 59, 60, 61} {
		for _, rec := range dec2.AddRepair(metas[ri], coded[ri]) {
			got[rec.Idx] = rec.Payload
		}
	}
	if len(got) != k {
		t.Fatalf("mixed Cauchy+fallback decoded %d/%d", len(got), k)
	}
	for i, want := range srcs {
		if !bytes.Equal(got[i], want) {
			t.Fatalf("mixed source %d mismatch", i)
		}
	}
}

func TestMoreRepairsHighLossAfterHeavyInitialSeal(t *testing.T) {
	const k = 24
	enc := NewEncoder()
	enc.SetCauchy(true)
	enc.SetHighLoss(true)
	enc.SetRetention(4, 0, 0)
	srcs := make([][]byte, k)
	for i := range srcs {
		srcs[i] = bytes.Repeat([]byte{byte(i + 1)}, 128)
		enc.AddSource(srcs[i])
	}
	// Initial seal emits 2*k = 48 repairs (> k+8 = 32), which previously starved HARQ completely.
	first, _ := enc.Seal(2 * k)
	if len(first) != 2*k {
		t.Fatalf("initial Seal = %d, want %d", len(first), 2*k)
	}
	more1, coded1 := enc.MoreRepairs(0, 6)
	if len(more1) != 6 {
		t.Fatalf("HighLoss MoreRepairs(6) after Seal(48) = %d, want 6", len(more1))
	}
	// Verify all seeds are distinct from initial Seal and still Cauchy-MDS valid.
	seen := make(map[uint32]bool, len(first)+len(more1))
	for _, m := range first {
		seen[m.Seed] = true
	}
	for _, m := range more1 {
		if seen[m.Seed] {
			t.Fatalf("MoreRepairs reused seed %#x", m.Seed)
		}
		seen[m.Seed] = true
	}
	// Verify the HARQ-supplied repairs actually reconstruct missing sources.
	dec := NewDecoder(4)
	dec.SetCauchy(true)
	got := make(map[int][]byte, k)
	for i := 0; i < k-6; i++ {
		for _, rec := range dec.AddSource(0, i, srcs[i]) {
			got[rec.Idx] = rec.Payload
		}
	}
	for i, m := range more1 {
		for _, rec := range dec.AddRepair(m, coded1[i]) {
			got[rec.Idx] = rec.Payload
		}
	}
	if len(got) != k {
		t.Fatalf("HARQ recovery got %d/%d", len(got), k)
	}
	// Exhaust the rest of the 2*k+16 HighLoss HARQ cap and verify boundedness.
	wantRest := (2*k + 16) - 6
	rest, _ := enc.MoreRepairs(0, 1000)
	if len(rest) != wantRest {
		t.Fatalf("remaining HighLoss MoreRepairs = %d, want %d", len(rest), wantRest)
	}
	if extra, _ := enc.MoreRepairs(0, 1); extra != nil {
		t.Fatalf("MoreRepairs past HighLoss cap returned %d repairs", len(extra))
	}
}
