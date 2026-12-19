// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !purego

package fec

import "golang.org/x/sys/cpu"

const pureGoKernel = false

// x/sys/cpu v0.50 only reports HasAVX512GFNI on AVX-512 machines. Check
// CPUID for the VEX form separately, after checking OS support for YMM.
var (
	useAVX128 = cpu.X86.HasAVX && cpu.X86.HasSSSE3
	useAVX2   = cpu.X86.HasAVX && cpu.X86.HasAVX2
	useAVX512 = useAVX2 && cpu.X86.HasAVX512 && cpu.X86.HasAVX512F && cpu.X86.HasAVX512BW
	useGFNI   = useAVX2 && hasGFNI()
	affine    [256]uint64
)

func init() {
	if !useGFNI {
		return
	}
	// GF2P8MULB uses 0x11B. Instead, build the binary linear map for
	// multiplication by c in our field. Output bit i is the dot product
	// of the input byte with matrix byte 7-i in GF2P8AFFINEQB.
	for c := range affine {
		for j := 0; j < 8; j++ {
			col := products[c][1<<j]
			for i := 0; i < 8; i++ {
				affine[c] |= uint64(col>>i&1) << (8*(7-i) + j)
			}
		}
	}
}

// n is a positive multiple of 16. All loads and stores allow unaligned data.
func addMulBlocks(dst, src *byte, n int, c byte) bool {
	switch {
	case useGFNI:
		addMulGFNI(dst, src, n, &affine[c])
	case useAVX2:
		addMulAVX2(dst, src, n, &nibbles[c])
	case useAVX128:
		addMulAVX128(dst, src, n, &nibbles[c])
	case cpu.X86.HasSSSE3:
		addMulSSSE3(dst, src, n, &nibbles[c])
	default:
		return false
	}
	return true
}

// n is a positive multiple of 64. Keep single-row and short operations on
// the narrower paths. The 512-bit kernel only uses AVX-512F and BW.
func addMul4Blocks(d0, d1, d2, d3, src *byte, n int, a, b, c, d byte) bool {
	switch {
	case useGFNI:
		addMul4GFNI(d0, d1, d2, d3, src, n, a, b, c, d)
	case useAVX512:
		addMul4AVX512(d0, d1, d2, d3, src, n, a, b, c, d)
	case useAVX2:
		addMul4AVX2(d0, d1, d2, d3, src, n, a, b, c, d)
	case useAVX128:
		addMul4AVX128(d0, d1, d2, d3, src, n, a, b, c, d)
	default:
		return false
	}
	return true
}

//go:noescape
func addMul4GFNI(d0, d1, d2, d3, src *byte, n int, a, b, c, d byte)

//go:noescape
func addMul4AVX512(d0, d1, d2, d3, src *byte, n int, a, b, c, d byte)

//go:noescape
func addMul4AVX2(d0, d1, d2, d3, src *byte, n int, a, b, c, d byte)

//go:noescape
func addMul4AVX128(d0, d1, d2, d3, src *byte, n int, a, b, c, d byte)

//go:noescape
func addMulAVX128(dst, src *byte, n int, table *[32]byte)

func hasGFNI() bool

//go:noescape
func addMulGFNI(dst, src *byte, n int, matrix *uint64)

//go:noescape
func addMulAVX2(dst, src *byte, n int, table *[32]byte)

//go:noescape
func addMulSSSE3(dst, src *byte, n int, table *[32]byte)
