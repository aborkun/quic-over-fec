// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"fmt"
	"math/rand"
	"testing"
)

func makeBenchSources(k, size int) [][]byte {
	rng := rand.New(rand.NewSource(12345))
	srcs := make([][]byte, k)
	for i := range srcs {
		b := make([]byte, size)
		rng.Read(b)
		srcs[i] = b
	}
	return srcs
}

func BenchmarkEncodeSealInto(b *testing.B) {
	const symSize = 1350
	cases := []struct{ k, r int }{
		{4, 2},
		{16, 4},
		{24, 8},
		{32, 10},
		{48, 24},
		{64, 32},
	}
	for _, tc := range cases {
		srcs := makeBenchSources(tc.k, symSize)
		b.Run(fmt.Sprintf("Cauchy_K%d_R%d", tc.k, tc.r), func(b *testing.B) {
			enc := NewEncoder()
			enc.SetCauchy(true)
			var rb RepairBuffer
			b.SetBytes(int64(tc.k * symSize))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for _, s := range srcs {
					enc.AddSource(s)
				}
				enc.SealInto(tc.r, &rb)
			}
		})
	}
}

func BenchmarkDecodeBorrowed(b *testing.B) {
	const symSize = 1350
	cases := []struct {
		k, miss int
	}{
		{16, 1},
		{16, 3},
		{24, 1},
		{24, 5},
		{32, 1},
		{32, 6},
		{32, 13},
		{48, 1},
		{48, 10},
		{48, 20},
		{64, 1},
		{64, 13},
		{64, 26},
	}
	for _, tc := range cases {
		srcs := makeBenchSources(tc.k, symSize)
		enc := NewEncoder()
		enc.SetCauchy(true)
		for _, s := range srcs {
			enc.AddSource(s)
		}
		metas, coded := enc.Seal(tc.miss)
		b.Run(fmt.Sprintf("Cauchy_K%d_Miss%d", tc.k, tc.miss), func(b *testing.B) {
			dec := NewDecoder(4)
			dec.SetCauchy(true)
			b.SetBytes(int64(tc.k * symSize))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				gen := uint32(i)
				for j := tc.miss; j < tc.k; j++ {
					dec.AddSourceBorrowed(gen, j, srcs[j])
				}
				for r := 0; r < tc.miss; r++ {
					m := metas[r]
					m.Gen = gen
					dec.AddRepairBorrowed(m, coded[r])
				}
			}
		})
	}
}

func BenchmarkAddMul(b *testing.B) {
	for _, n := range []int{1350, 1408} {
		dst := make([]byte, n)
		src := make([]byte, n)
		for i := range src {
			src[i] = byte(i*37 + 11)
		}
		b.Run(fmt.Sprintf("Single_%dB", n), func(b *testing.B) {
			b.SetBytes(int64(n))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				addMul(dst, src, 0x53)
			}
		})
	}
	for _, n := range []int{1408} {
		d0, d1, d2, d3 := make([]byte, n), make([]byte, n), make([]byte, n), make([]byte, n)
		src := make([]byte, n)
		for i := range src {
			src[i] = byte(i*37 + 11)
		}
		b.Run(fmt.Sprintf("Quad_%dB", n), func(b *testing.B) {
			b.SetBytes(int64(4 * n))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				addMul4(d0, d1, d2, d3, src, 0x53, 0x91, 0x2f, 0xe7)
			}
		})
		b.Run(fmt.Sprintf("PureGo_4xScalar_vs_Fused_%dB/4xScalar", n), func(b *testing.B) {
			b.SetBytes(int64(4 * n))
			for i := 0; i < b.N; i++ {
				for _, pair := range []struct {
					dst []byte
					c   byte
				}{{d0, 0x53}, {d1, 0x91}, {d2, 0x2f}, {d3, 0xe7}} {
					row := &products[pair.c]
					for k, v := range src {
						pair.dst[k] ^= row[v]
					}
				}
			}
		})
		b.Run(fmt.Sprintf("PureGo_4xScalar_vs_Fused_%dB/FusedLUT", n), func(b *testing.B) {
			b.SetBytes(int64(4 * n))
			for i := 0; i < b.N; i++ {
				addMul4FusedLUT(d0, d1, d2, d3, src, 0x53, 0x91, 0x2f, 0xe7)
			}
		})
		b.Run(fmt.Sprintf("PureGo_Coeff1_vs_Xor64_%dB/LUT", n), func(b *testing.B) {
			b.SetBytes(int64(n))
			row := &products[1]
			for i := 0; i < b.N; i++ {
				for k, v := range src {
					d0[k] ^= row[v]
				}
			}
		})
		b.Run(fmt.Sprintf("PureGo_Coeff1_vs_Xor64_%dB/Xor64", n), func(b *testing.B) {
			b.SetBytes(int64(n))
			for i := 0; i < b.N; i++ {
				xorBytes(d0, src)
			}
		})
	}
}

// naiveFullMatrixSolve solves the full K x K system directly (treating known
// sources as identity rows and repairs as dense rows) to provide a clean
// algorithmic baseline against solve.go's reduced m x m elimination.
func naiveFullMatrixSolve(k, e int, have []sourceRow, repairs [][]byte, seeds []uint32, cauchy bool) [][]byte {
	mat := make([]byte, k*k)
	rhs := make([][]byte, k)
	row := 0
	for _, h := range have {
		mat[row*k+h.idx] = 1
		rhs[row] = append([]byte(nil), h.sym...)
		if len(rhs[row]) < e {
			buf := make([]byte, e)
			copy(buf, rhs[row])
			rhs[row] = buf
		}
		row++
	}
	for i := 0; row < k && i < len(repairs); i++ {
		fillCoeffsFor(seeds[i], k, cauchy, mat[row*k:(row+1)*k])
		rhs[row] = append([]byte(nil), repairs[i]...)
		row++
	}
	for col := 0; col < k; col++ {
		piv := col
		for piv < k && mat[piv*k+col] == 0 {
			piv++
		}
		if piv == k {
			return nil
		}
		if piv != col {
			for j := col; j < k; j++ {
				mat[col*k+j], mat[piv*k+j] = mat[piv*k+j], mat[col*k+j]
			}
			rhs[col], rhs[piv] = rhs[piv], rhs[col]
		}
		inv := ginv(mat[col*k+col])
		if inv != 1 {
			scale(mat[col*k+col:(col+1)*k], inv)
			scale(rhs[col], inv)
		}
		for r := 0; r < k; r++ {
			if r == col {
				continue
			}
			c := mat[r*k+col]
			if c == 0 {
				continue
			}
			addMul(mat[r*k+col:(r+1)*k], mat[col*k+col:(col+1)*k], c)
			addMul(rhs[r], rhs[col], c)
		}
	}
	return rhs
}

func BenchmarkSolveFullVsReduced(b *testing.B) {
	const symSize = 1350
	cases := []struct{ k, miss int }{
		{16, 1},
		{16, 3},
		{32, 1},
		{32, 6},
		{64, 1},
		{64, 6},
		{64, 13},
	}
	for _, tc := range cases {
		srcs := makeBenchSources(tc.k, symSize)
		enc := NewEncoder()
		enc.SetCauchy(true)
		for _, s := range srcs {
			enc.AddSource(s)
		}
		metas, coded := enc.Seal(tc.miss)
		eSize := int(metas[0].E)
		stride := rowSize(eSize)

		have := make([]sourceRow, 0, tc.k-tc.miss)
		var seen sourceSet
		for j := tc.miss; j < tc.k; j++ {
			seen.take(j)
			have = append(have, sourceRow{idx: j, sym: putSymbol(nil, srcs[j])})
		}
		seeds := make([]uint32, tc.miss)
		origRepairs := make([][]byte, tc.miss)
		for r := 0; r < tc.miss; r++ {
			seeds[r] = metas[r].Seed
			origRepairs[r] = copyRow(nil, coded[r], 0)
		}

		b.Run(fmt.Sprintf("FullKxK_K%d_Miss%d", tc.k, tc.miss), func(b *testing.B) {
			b.SetBytes(int64(tc.miss * symSize))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if out := naiveFullMatrixSolve(tc.k, stride, have, origRepairs, seeds, true); out == nil {
					b.Fatal("singular")
				}
			}
		})

		b.Run(fmt.Sprintf("ReducedMxM_K%d_Miss%d", tc.k, tc.miss), func(b *testing.B) {
			var s solver
			workRepairs := make([]repairRow, tc.miss)
			for r := range workRepairs {
				workRepairs[r].coded = make([]byte, stride)
			}
			gs := &genState{
				symbols: symbols{have: have, repairs: workRepairs, repairIDs: seeds},
				k:       tc.k,
				e:       eSize,
				known:   true,
				seen:    seen,
			}
			b.SetBytes(int64(tc.miss * symSize))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for r := range workRepairs {
					copy(workRepairs[r].coded, origRepairs[r])
				}
				if !s.solve(gs, true) {
					b.Fatal("singular")
				}
			}
		})
	}
}
