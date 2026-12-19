// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package fec is tsubasa's forward-error-correction core: a generation-based
// random linear code over GF(256). Source datagrams are sent verbatim
// (systematic -- zero decode cost when nothing is lost); a tunable number of
// repair symbols per generation lets the receiver reconstruct losses, including
// bursts, without a retransmit round trip. This is the loss-resilience half of
// "a good experience even on a bad line"; the redundancy ratio is meant to be
// driven by the measured loss rate.
//
// GF(256) uses the primitive polynomial 0x11D (x^8+x^4+x^3+x^2+1), the same
// field as Reed-Solomon. Scalar and vector products use the same field tables.
package fec

import "encoding/binary"

var (
	products = multiplicationTable() // one lookup per byte in a scalar multiply-add
	inverse  [256]byte
	nibbles  [256][32]byte // products of the low and high nibbles, respectively
)

func multiplicationTable() (table [256][256]byte) {
	// Multiplication by c is linear over GF(2). Extend a row by one
	// input bit at a time, reducing each successive power of x modulo 0x11D.
	for c := range table {
		row := &table[c]
		x := c
		for bit := 1; bit < 256; bit <<= 1 {
			for i := 0; i < bit; i++ {
				row[bit+i] = row[i] ^ byte(x)
			}
			x <<= 1
			if x&0x100 != 0 {
				x ^= 0x11D
			}
		}
	}
	return table
}

func init() {
	for c := range products {
		row := &products[c]
		for i, v := range row {
			if v == 1 {
				inverse[c] = byte(i)
				break
			}
		}
		for i := 0; i < 16; i++ {
			nibbles[c][i] = row[i]
			nibbles[c][16+i] = row[i<<4]
		}
	}
}

func gmul(a, b byte) byte { return products[a][b] }

// ginv returns 1/a in GF(256); a must be non-zero.
func ginv(a byte) byte { return inverse[a] }

// addMul XORs c*src into dst. A short source is implicitly zero-extended.
// The slices may be identical (scale), so no two blocks may overlap.
func addMul(dst, src []byte, c byte) {
	if c == 0 || len(src) == 0 {
		return
	}
	dst = dst[:len(src)]
	if n := len(src) &^ 15; n != 0 && addMulBlocks(&dst[0], &src[0], n, c) {
		src = src[n:]
		dst = dst[n:]
	}
	if len(src) == 0 {
		return
	}
	if c == 1 {
		xorBytes(dst, src)
		return
	}
	row := &products[c]
	for i, v := range src {
		dst[i] ^= row[v]
	}
}

func xorBytes(dst, src []byte) {
	i := 0
	for ; i+8 <= len(src); i += 8 {
		binary.LittleEndian.PutUint64(dst[i:], binary.LittleEndian.Uint64(dst[i:])^binary.LittleEndian.Uint64(src[i:]))
	}
	for ; i < len(src); i++ {
		dst[i] ^= src[i]
	}
}

// addMul4 updates four distinct rows from one source. All rows, including
// the source, are disjoint. Check lengths in Go before entering assembly.
func addMul4(d0, d1, d2, d3, src []byte, a, b, c, d byte) {
	n := len(src)
	if n >= 128 && n&63 == 0 && n <= len(d0) && n <= len(d1) && n <= len(d2) && n <= len(d3) &&
		addMul4Blocks(&d0[0], &d1[0], &d2[0], &d3[0], &src[0], n, a, b, c, d) {
		return
	}
	if pureGoKernel && n > 0 && n <= len(d0) && n <= len(d1) && n <= len(d2) && n <= len(d3) &&
		a != 0 && b != 0 && c != 0 && d != 0 {
		addMul4FusedLUT(d0[:n], d1[:n], d2[:n], d3[:n], src, a, b, c, d)
		return
	}
	addMul(d0, src, a)
	addMul(d1, src, b)
	addMul(d2, src, c)
	addMul(d3, src, d)
}

// addMul4FusedLUT fuses four pure-Go GF(256) multiply-accumulates into a single
// pass over src so each source byte is loaded once and bounds checks are hoisted.
func addMul4FusedLUT(d0, d1, d2, d3, src []byte, a, b, c, d byte) {
	ra, rb, rc, rd := &products[a], &products[b], &products[c], &products[d]
	n := len(src)
	_ = d0[n-1]
	_ = d1[n-1]
	_ = d2[n-1]
	_ = d3[n-1]
	for i, v := range src {
		d0[i] ^= ra[v]
		d1[i] ^= rb[v]
		d2[i] ^= rc[v]
		d3[i] ^= rd[v]
	}
}

// scale does v[i] *= c in place. x + (c+1)*x = c*x in characteristic two.
func scale(v []byte, c byte) {
	switch c {
	case 0:
		clear(v)
	case 1:
		return
	default:
		addMul(v, v, c^1)
	}
}

// cauchySeedBit tags RepairMeta.Seed values that specify a deterministic GF(256)
// Cauchy MDS row x_r = k + r (in bits 0..7) rather than an xorshift PRNG seed.
// Only used when both peers negotiate crypto.CapCauchyFEC.
const cauchySeedBit uint32 = 1 << 31

func cauchySeed(k, r int) (uint32, bool) {
	if k <= 0 || k >= 256 || r < 0 || k+r >= 256 {
		return 0, false
	}
	return cauchySeedBit | uint32(k+r), true
}

func isCauchySeed(seed uint32, k int) (byte, bool) {
	if k <= 0 || k >= 256 || seed&^uint32(0xFF) != cauchySeedBit {
		return 0, false
	}
	x := byte(seed & 0xFF)
	if int(x) < k {
		return 0, false
	}
	return x, true
}

// Both ends walk the same coefficient sequence, one non-zero coefficient per
// source. The encoder can consume it directly without allocating a row.
type coeffStream struct {
	state    uint64
	cauchy   bool
	splitMix bool
	x        byte
	idx      byte
}

func newCoeffs(seed uint32) coeffStream { return coeffStream{state: uint64(seed)<<1 | 1} }

func newCauchyCoeffs(x byte) coeffStream { return coeffStream{cauchy: true, x: x} }

// newSplitMixCoeffs produces non-linear full-rank GF(256) coefficients when
// CapCauchyFEC overflows k+r >= 256 (avoiding xorshift64's GF(2)-linear rank
// ceiling at large K while keeping legacy !cauchy peers bit-exact).
func newSplitMixCoeffs(seed uint32) coeffStream {
	return coeffStream{state: uint64(seed)*0x9e3779b97f4a7c15 + 1, splitMix: true}
}

func (s *coeffStream) next() byte {
	if s.cauchy {
		c := inverse[s.x^s.idx]
		s.idx++
		return c
	}
	if s.splitMix {
		s.state += 0x9e3779b97f4a7c15
		z := s.state
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		z ^= z >> 31
		if byte(z) == 0 {
			return 1
		}
		return byte(z)
	}
	x := s.state
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	s.state = x
	if byte(x) == 0 {
		return 1
	}
	return byte(x)
}

func fillCoeffs(seed uint32, dst []byte) {
	s := newCoeffs(seed)
	for i := range dst {
		dst[i] = s.next()
	}
}

func fillCoeffsFor(seed uint32, k int, cauchy bool, dst []byte) {
	if cauchy {
		if x, ok := isCauchySeed(seed, k); ok && len(dst) <= k {
			for i := range dst {
				dst[i] = inverse[x^byte(i)]
			}
			return
		}
		s := newSplitMixCoeffs(seed)
		for i := range dst {
			dst[i] = s.next()
		}
		return
	}
	fillCoeffs(seed, dst)
}

func genCoeffs(seed uint32, n int) []byte {
	out := make([]byte, n)
	fillCoeffs(seed, out)
	return out
}
