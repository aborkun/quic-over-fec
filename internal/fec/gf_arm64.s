// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !purego

#include "textflag.h"

// One table lookup per nibble, then XOR both products into the destination.
#define MUL16(src, dst, tmp) \
	VUSHR $4, src, tmp;       \
	VAND V2.B16, src, src;    \
	VTBL src, [V0.B16], src;  \
	VTBL tmp, [V1.B16], tmp;  \
	VEOR src, dst, dst;       \
	VEOR tmp, dst, dst

TEXT ·addMulNEON(SB), NOSPLIT, $0-32
	MOVD dst+0(FP), R0
	MOVD src+8(FP), R1
	MOVD n+16(FP), R2
	MOVD table+24(FP), R3
	VLD1 (R3), [V0.B16, V1.B16]
	VMOVI $15, V2.B16
	CMP $32, R2
	BLT tail
loop:
	VLD1.P 32(R1), [V3.B16, V4.B16]
	VLD1 (R0), [V5.B16, V6.B16]
	MUL16(V3.B16, V5.B16, V7.B16)
	MUL16(V4.B16, V6.B16, V8.B16)
	VST1.P [V5.B16, V6.B16], 32(R0)
	SUB $32, R2
	CMP $32, R2
	BGE loop
tail:
	CBZ R2, done
	VLD1 (R1), [V3.B16]
	VLD1 (R0), [V5.B16]
	MUL16(V3.B16, V5.B16, V7.B16)
	VST1 [V5.B16], (R0)
done:
	RET
