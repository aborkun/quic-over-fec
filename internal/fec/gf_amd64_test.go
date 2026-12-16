// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !purego

package fec

import (
	"testing"

	"golang.org/x/sys/cpu"
)

// Exercise all four destinations, including zero factors during elimination.
func TestAMD64FourRows(t *testing.T) {
	for _, tc := range []struct {
		name string
		ok   bool
		mul  func(*byte, *byte, *byte, *byte, *byte, int, byte, byte, byte, byte)
	}{
		{"AVX128", useAVX128, addMul4AVX128},
		{"AVX2", useAVX2, addMul4AVX2},
		{"AVX512BW", useAVX512, addMul4AVX512},
		{"GFNI", useGFNI, addMul4GFNI},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.ok {
				t.Skip("unsupported CPU feature")
			}
			for _, n := range []int{128, 192, 1280, 65536} {
				src := make([]byte, n+1)[1:]
				for i := range src {
					src[i] = byte(i)
				}
				var dst [4][]byte
				for j := range dst {
					dst[j] = make([]byte, n+6)
					for i := range dst[j] {
						dst[j][i] = byte(i + j)
					}
				}
				coeff := [4]byte{0x93, 0, 1, 0xff}
				tc.mul(&dst[0][1], &dst[1][2], &dst[2][3], &dst[3][4], &src[0], n,
					coeff[0], coeff[1], coeff[2], coeff[3])
				for j, row := range dst {
					for i, got := range row {
						want := byte(i + j)
						if pos := i - j - 1; pos >= 0 && pos < n {
							want ^= gmul(byte(pos), coeff[j])
						}
						if got != want {
							t.Fatalf("length %d, row %d byte %d: got %x, want %x", n, j, i, got, want)
						}
					}
				}
			}
		})
	}
}

// Exercise the narrower backends too when the test host supports GFNI.
func TestAMD64Blocks(t *testing.T) {
	for _, tc := range []struct {
		name string
		ok   bool
		mul  func(*byte, *byte, int, byte)
	}{
		{"SSSE3", cpu.X86.HasSSSE3, func(d, s *byte, n int, c byte) { addMulSSSE3(d, s, n, &nibbles[c]) }},
		{"AVX128", useAVX128, func(d, s *byte, n int, c byte) { addMulAVX128(d, s, n, &nibbles[c]) }},
		{"AVX2", useAVX2, func(d, s *byte, n int, c byte) { addMulAVX2(d, s, n, &nibbles[c]) }},
		{"GFNI", useGFNI, func(d, s *byte, n int, c byte) { addMulGFNI(d, s, n, &affine[c]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.ok {
				t.Skip("unsupported CPU feature")
			}
			var data [385]byte
			for n := 256; n < len(data); n += 16 {
				for i := range data {
					data[i] = byte(i)
				}
				tc.mul(&data[1], &data[1], n, 0xae)
				for i, v := range data {
					want := byte(i)
					if i > 0 && i <= n {
						want ^= polynomialProduct(byte(i), 0xae)
					}
					if v != want {
						t.Fatalf("size %d at %d: got %x, want %x", n, i, v, want)
					}
				}
			}
		})
	}
}
