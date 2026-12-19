// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !purego

package fec

import "golang.org/x/sys/cpu"

const pureGoKernel = false

func addMulBlocks(dst, src *byte, n int, c byte) bool {
	if !cpu.ARM64.HasASIMD {
		return false
	}
	addMulNEON(dst, src, n, &nibbles[c])
	return true
}

//go:noescape
func addMulNEON(dst, src *byte, n int, table *[32]byte)
