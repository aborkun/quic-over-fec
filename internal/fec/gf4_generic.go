// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build purego || !amd64

package fec

func addMul4Blocks(d0, d1, d2, d3, src *byte, n int, a, b, c, d byte) bool { return false }
