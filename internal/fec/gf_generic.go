// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build purego || (!amd64 && !arm64)

package fec

func addMulBlocks(dst, src *byte, n int, c byte) bool { return false }
