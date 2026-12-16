// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// Compare against a literal length-prefixed, zero-padded scalar encoding.
// Repeatedly change both dimensions and dirty every returned output byte.
func TestRepairBufferReuse(t *testing.T) {
	enc := NewEncoder()
	enc.SetRetention(1, 0, 0)
	var dst RepairBuffer
	for gen, size := range []int{1300, 1250, 1217, 129, 128, 127, 2, MaxSymE} {
		src := [][]byte{bytes.Repeat([]byte{0xa5}, size-2), nil, bytes.Repeat([]byte{0x11}, (size-2)*3/4)}
		for _, p := range src {
			enc.AddSource(p)
		}
		check := func(first, n int, metas []RepairMeta, coded [][]byte) {
			t.Helper()
			if len(metas) != n || len(coded) != n {
				t.Fatalf("gen %d got %d/%d repairs, want %d", gen, len(metas), len(coded), n)
			}
			for r, m := range metas {
				seed := repairSeed(uint32(gen), first+r)
				if m != (RepairMeta{Gen: uint32(gen), K: uint16(len(src)), E: uint16(size), Seed: seed}) {
					t.Fatalf("gen %d repair %d: bad metadata %+v", gen, first+r, m)
				}
				want := make([]byte, size)
				for j, c := range genCoeffs(seed, len(src)) {
					want[0] ^= gmul(c, byte(len(src[j])>>8))
					want[1] ^= gmul(c, byte(len(src[j])))
					for i, b := range src[j] {
						want[2+i] ^= gmul(c, b)
					}
				}
				if !bytes.Equal(coded[r], want) || cap(coded[r]) != size {
					t.Fatalf("gen %d repair %d: wrong bytes or capacity", gen, first+r)
				}
				for i := range coded[r] {
					coded[r][i] = 0x55
				}
			}
		}
		metas, coded := enc.SealInto(6, &dst)
		check(0, 6, metas, coded)
		metas, coded = enc.MoreRepairsInto(uint32(gen), 10, &dst)
		check(6, 5, metas, coded)
	}
}

// Mix the two ownership modes across generations and within a single solve.
// An owned result must never be recycled, regardless of which Add cached it.
func TestBorrowedAndOwnedResults(t *testing.T) {
	enc, dec := NewEncoder(), NewDecoder(4)
	var dst RepairBuffer
	var owned []Recovered
	for gen := uint32(0); gen < 4; gen++ {
		var src [8][]byte
		for i := range src {
			src[i] = bytes.Repeat([]byte{byte(gen*10 + uint32(i))}, 1250-i*7)
			enc.AddSource(src[i])
		}
		metas, coded := enc.SealInto(8, &dst)
		for i := 0; i < 3; i++ {
			in := bytes.Clone(src[i])
			out := dec.AddSourceBorrowed(gen, i, in)
			if len(out) != 1 || out[0].Idx != i || &out[0].Payload[0] != &in[0] {
				t.Fatalf("gen %d: source %d was not borrowed", gen, i)
			}
			clear(in)
		}
		var out []Recovered
		for i, m := range metas {
			if gen == 0 && i >= 4 {
				out = dec.AddRepair(m, coded[i])
			} else {
				out = dec.AddRepairBorrowed(m, coded[i])
			}
			clear(coded[i])
			if len(out) > 0 {
				break
			}
		}
		if len(out) != 5 {
			t.Fatalf("gen %d got %d reconstructed sources, want 5", gen, len(out))
		}
		if gen == 0 {
			owned = out
		}
		for i, r := range out {
			if r.Idx != 3+i || !r.Reconstructed || !bytes.Equal(r.Payload, src[r.Idx]) {
				t.Fatalf("gen %d: wrong recovery at %d", gen, i)
			}
		}
		if dec.AddSourceBorrowed(gen, 7, src[7]) != nil {
			t.Fatal("duplicate source delivered")
		}
	}
	for i, r := range owned {
		if r.Idx != i+3 || !bytes.Equal(r.Payload, bytes.Repeat([]byte{byte(i + 3)}, 1250-(i+3)*7)) {
			t.Fatal("owned repair result was recycled")
		}
	}
}

func TestUnsolvedRowsRecycledOnRetirement(t *testing.T) {
	dec := NewDecoder(1)
	payload := bytes.Repeat([]byte{0x23}, 1250)
	owned := dec.AddSource(0, 0, payload)
	dec.AddRepair(RepairMeta{Gen: 0, K: 4, E: 1252, Seed: 1}, make([]byte, 1252))
	dec.AddSourceBorrowed(1, 0, bytes.Repeat([]byte{0x55}, len(payload)))
	if len(dec.free) != 1 {
		t.Fatalf("retired two rows and consumed one, got %d free", len(dec.free))
	}
	dec.AddSourceBorrowed(1, 1, bytes.Repeat([]byte{0x66}, len(payload)))
	if len(dec.free) != 0 {
		t.Fatal("second source did not consume the remaining row")
	}
	if !bytes.Equal(owned[0].Payload, payload) {
		t.Fatal("reused rows changed a previously delivered source")
	}
	if dec.AddSourceBorrowed(0, 0, payload) != nil || len(dec.AddSourceBorrowed(0, 1, payload)) != 1 {
		t.Fatal("retirement lost the set of delivered indices")
	}
}

func TestInternalPaddingIsNotData(t *testing.T) {
	// The claimed payload fits the rounded buffer but exceeds the wire E.
	m := RepairMeta{K: 1, E: 129, Seed: 1}
	coded := make([]byte, m.E)
	binary.BigEndian.PutUint16(coded, 128)
	scale(coded, genCoeffs(m.Seed, 1)[0])
	if out := NewDecoder(1).AddRepairBorrowed(m, coded); out != nil {
		t.Fatal("decoder accepted a payload extending into internal padding")
	}
}
