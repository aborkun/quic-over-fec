// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !purego

#include "textflag.h"

// Four independent destinations, one shared source. The caller supplies a
// positive multiple of 64 bytes. All memory operands allow unaligned data.
#define ROWS \
	MOVQ d0+0(FP), R8;  \
	MOVQ d1+8(FP), R9;  \
	MOVQ d2+16(FP), R10; \
	MOVQ d3+24(FP), R11; \
	MOVQ src+32(FP), SI; \
	MOVQ n+40(FP), CX;   \
	XORL AX, AX

DATA nibbleMask<>+0(SB)/8, $0x0f0f0f0f0f0f0f0f
DATA nibbleMask<>+8(SB)/8, $0x0f0f0f0f0f0f0f0f
GLOBL nibbleMask<>(SB), RODATA|NOPTR, $16

#define TABLES(load, l0, h0, l1, h1, l2, h2, l3, h3, mask) \
	LEAQ ·nibbles(SB), BX; \
	MOVBLZX a+48(FP), DX;  \
	SHLQ $5, DX;           \
	load (BX)(DX*1), l0;   \
	load 16(BX)(DX*1), h0; \
	MOVBLZX b+49(FP), DX;  \
	SHLQ $5, DX;           \
	load (BX)(DX*1), l1;   \
	load 16(BX)(DX*1), h1; \
	MOVBLZX c+50(FP), DX;  \
	SHLQ $5, DX;           \
	load (BX)(DX*1), l2;   \
	load 16(BX)(DX*1), h2; \
	MOVBLZX d+51(FP), DX;  \
	SHLQ $5, DX;           \
	load (BX)(DX*1), l3;   \
	load 16(BX)(DX*1), h3; \
	load nibbleMask<>(SB), mask

#define PRODUCT(dst, l, h, lo, hi, t, u) \
	VPSHUFB lo, l, t;          \
	VPSHUFB hi, h, u;          \
	VPXOR (dst)(AX*1), t, t;   \
	VPXOR u, t, t;             \
	VMOVDQU t, (dst)(AX*1)

// VEX.128 has three-operand shuffles on Ivy Bridge. Keep every arithmetic
// instruction at XMM width here. The YMM integer forms would require AVX2.
TEXT ·addMul4AVX128(SB), NOSPLIT, $0-52
	ROWS
	TABLES(VMOVDQU, X0, X1, X2, X3, X4, X5, X6, X7, X8)
xloop:
	VMOVDQU (SI)(AX*1), X9
	VPSRLW $4, X9, X10
	VPAND X8, X9, X9
	VPAND X8, X10, X10
	PRODUCT(R8, X0, X1, X9, X10, X11, X12)
	PRODUCT(R9, X2, X3, X9, X10, X11, X12)
	PRODUCT(R10, X4, X5, X9, X10, X11, X12)
	PRODUCT(R11, X6, X7, X9, X10, X11, X12)
	ADDQ $16, AX
	CMPQ AX, CX
	JB xloop
	RET

TEXT ·addMul4AVX2(SB), NOSPLIT, $0-52
	ROWS
	TABLES(VBROADCASTI128, Y0, Y1, Y2, Y3, Y4, Y5, Y6, Y7, Y8)
yloop:
	VMOVDQU (SI)(AX*1), Y9
	VPSRLW $4, Y9, Y10
	VPAND Y8, Y9, Y9
	VPAND Y8, Y10, Y10
	PRODUCT(R8, Y0, Y1, Y9, Y10, Y11, Y12)
	PRODUCT(R9, Y2, Y3, Y9, Y10, Y11, Y12)
	PRODUCT(R10, Y4, Y5, Y9, Y10, Y11, Y12)
	PRODUCT(R11, Y6, Y7, Y9, Y10, Y11, Y12)
	ADDQ $32, AX
	CMPQ AX, CX
	JB yloop
	VZEROUPPER
	RET

// The truth table 0x96 is the XOR of all three operands.
#define PRODUCT512(dst, l, h) \
	VPSHUFB Z9, l, Z11;                       \
	VPSHUFB Z10, h, Z12;                      \
	VPTERNLOGD $0x96, (dst)(AX*1), Z12, Z11;  \
	VMOVDQU64 Z11, (dst)(AX*1)

TEXT ·addMul4AVX512(SB), NOSPLIT, $0-52
	ROWS
	TABLES(VBROADCASTI32X4, Z0, Z1, Z2, Z3, Z4, Z5, Z6, Z7, Z8)
zloop:
	VMOVDQU64 (SI)(AX*1), Z9
	VPSRLW $4, Z9, Z10
	VPANDD Z8, Z9, Z9
	VPANDD Z8, Z10, Z10
	PRODUCT512(R8, Z0, Z1)
	PRODUCT512(R9, Z2, Z3)
	PRODUCT512(R10, Z4, Z5)
	PRODUCT512(R11, Z6, Z7)
	ADDQ $64, AX
	CMPQ AX, CX
	JB zloop
	VZEROUPPER
	RET

#define AFFINE(dst, matrix, t) \
	VGF2P8AFFINEQB $0, matrix, Y4, t; \
	VPXOR (dst)(AX*1), t, t;          \
	VMOVDQU t, (dst)(AX*1)

TEXT ·addMul4GFNI(SB), NOSPLIT, $0-52
	ROWS
	LEAQ ·affine(SB), BX
	MOVBLZX a+48(FP), DX
	VPBROADCASTQ (BX)(DX*8), Y0
	MOVBLZX b+49(FP), DX
	VPBROADCASTQ (BX)(DX*8), Y1
	MOVBLZX c+50(FP), DX
	VPBROADCASTQ (BX)(DX*8), Y2
	MOVBLZX d+51(FP), DX
	VPBROADCASTQ (BX)(DX*8), Y3
gloop:
	VMOVDQU (SI)(AX*1), Y4
	AFFINE(R8, Y0, Y5)
	AFFINE(R9, Y1, Y6)
	AFFINE(R10, Y2, Y7)
	AFFINE(R11, Y3, Y8)
	ADDQ $32, AX
	CMPQ AX, CX
	JB gloop
	VZEROUPPER
	RET
