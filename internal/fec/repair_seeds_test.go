// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"bytes"
	"testing"

	"github.com/aborkun/quic-over-fec/internal/frame"
)

func TestRepairSeedsRecoverFromOnlyEnoughRepairs(t *testing.T) {
	const sources = 64
	lost := []int{56, 7, 0, 5, 58, 51, 37, 2, 42, 44, 60, 6, 49, 22, 15, 1, 48, 47, 50, 41, 39, 30, 43, 29, 9, 53, 11, 62}
	missing := make(map[int]bool, len(lost))
	for _, i := range lost {
		missing[i] = true
	}
	enc, dec := NewEncoder(), NewDecoder(1)
	enc.SetRetention(4, 0, 0)
	data := make([][]byte, sources)
	for i := range data {
		data[i] = bytes.Repeat([]byte{byte(i), byte(i ^ 0x65)}, 1+i)
		enc.AddSource(data[i])
		if !missing[i] {
			dec.AddSource(0, i, data[i])
		}
	}

	firstMeta, firstRepairs := enc.Seal(len(lost) / 2)
	extraMeta, extraRepairs := enc.MoreRepairs(0, len(lost)-len(firstMeta))
	metas, repairs := append(firstMeta, extraMeta...), append(firstRepairs, extraRepairs...)
	if len(metas) != len(lost) || len(repairs) != len(lost) {
		t.Fatalf("got %d repair headers and %d payloads for %d losses", len(metas), len(repairs), len(lost))
	}
	for i, m := range metas {
		wire := frame.BuildFecRepair(m.Gen, m.K, m.E, m.Seed, repairs[i], 0)
		parsed, err := frame.Parse(wire)
		if err != nil {
			t.Fatal(err)
		}
		// The old frame and decoder reconstruct the coefficients from the supplied seed.
		legacy := RepairMeta{Gen: parsed.FecGen, K: parsed.FecK, E: parsed.FecE, Seed: parsed.FecSeed}
		for _, out := range dec.AddRepair(legacy, parsed.Data) {
			if !out.Reconstructed || !missing[out.Idx] || !bytes.Equal(out.Payload, data[out.Idx]) {
				t.Fatalf("unexpected recovered source %d", out.Idx)
			}
			delete(missing, out.Idx)
		}
	}
	if len(missing) != 0 {
		t.Fatalf("recovered %d of %d lost sources from exactly %d repairs", len(lost)-len(missing), len(lost), len(lost))
	}
}
