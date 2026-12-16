// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !purego

#include "textflag.h"

// CPUID.(EAX=7,ECX=0):ECX[8]. Called only on AVX2 machines.
TEXT ·hasGFNI(SB), NOSPLIT, $0-1
	MOVL $7, AX
	XORL CX, CX
	CPUID
	SHRL $8, CX
	ANDL $1, CX
	MOVB CL, ret+0(FP)
	RET

DATA mask<>+0(SB)/8, $0x0f0f0f0f0f0f0f0f
DATA mask<>+8(SB)/8, $0x0f0f0f0f0f0f0f0f
GLOBL mask<>(SB), RODATA|NOPTR, $16

// Products of the two nibbles are independent. Use explicit unaligned
// loads for both slices on the legacy (non-VEX) path.
#define SSSE3_BLOCK(off) \
	MOVOU off(SI), X3;       \
	MOVOU off(DI), X4;       \
	MOVO X3, X5;             \
	PSRLW $4, X5;            \
	PAND X2, X3;             \
	PAND X2, X5;             \
	MOVO X0, X6;             \
	MOVO X1, X7;             \
	PSHUFB X3, X6;           \
	PSHUFB X5, X7;           \
	PXOR X6, X4;             \
	PXOR X7, X4;             \
	MOVOU X4, off(DI)

TEXT ·addMulSSSE3(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), CX
	MOVQ table+24(FP), DX
	MOVOU (DX), X0
	MOVOU 16(DX), X1
	MOVOU mask<>(SB), X2
	CMPQ CX, $32
	JB ssse3Tail
ssse3Loop:
	SSSE3_BLOCK(0)
	SSSE3_BLOCK(16)
	ADDQ $32, SI
	ADDQ $32, DI
	SUBQ $32, CX
	CMPQ CX, $32
	JAE ssse3Loop
ssse3Tail:
	TESTQ CX, CX
	JZ ssse3Done
	SSSE3_BLOCK(0)
ssse3Done:
	RET

// Each 128-bit lane has its own copy of the lookup tables. The last
// 16 bytes, if present, use the low halves of the same registers.
#define VEX_BLOCK(off, lo, hi, mask, a, b) \
	VMOVDQU off(SI), a;       \
	VPSRLW $4, a, b;          \
	VPAND mask, a, a;         \
	VPAND mask, b, b;         \
	VPSHUFB a, lo, a;         \
	VPSHUFB b, hi, b;         \
	VPXOR off(DI), a, a;      \
	VPXOR a, b, b;            \
	VMOVDQU b, off(DI)

// Same non-destructive shuffles on pre-AVX2 CPUs using only VEX.128.
TEXT ·addMulAVX128(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), CX
	MOVQ table+24(FP), DX
	VMOVDQU (DX), X0
	VMOVDQU 16(DX), X1
	VMOVDQU mask<>(SB), X2
	CMPQ CX, $32
	JB avx128Tail
avx128Loop:
	VEX_BLOCK(0, X0, X1, X2, X3, X4)
	VEX_BLOCK(16, X0, X1, X2, X5, X6)
	ADDQ $32, SI
	ADDQ $32, DI
	SUBQ $32, CX
	CMPQ CX, $32
	JAE avx128Loop
avx128Tail:
	TESTQ CX, CX
	JZ avx128Done
	VEX_BLOCK(0, X0, X1, X2, X3, X4)
avx128Done:
	RET

TEXT ·addMulAVX2(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), CX
	MOVQ table+24(FP), DX
	VBROADCASTI128 (DX), Y0
	VBROADCASTI128 16(DX), Y1
	VBROADCASTI128 mask<>(SB), Y2
	CMPQ CX, $64
	JB avx2Tail
avx2Loop:
	VEX_BLOCK(0, Y0, Y1, Y2, Y3, Y4)
	VEX_BLOCK(32, Y0, Y1, Y2, Y5, Y6)
	ADDQ $64, SI
	ADDQ $64, DI
	SUBQ $64, CX
	CMPQ CX, $64
	JAE avx2Loop
avx2Tail:
	TESTQ $32, CX
	JZ avx2Last
	VEX_BLOCK(0, Y0, Y1, Y2, Y3, Y4)
	ADDQ $32, SI
	ADDQ $32, DI
avx2Last:
	TESTQ $16, CX
	JZ avx2Done
	VEX_BLOCK(0, X0, X1, X2, X3, X4)
avx2Done:
	VZEROUPPER
	RET

#define GFNI_BLOCK(off, matrix, a) \
	VMOVDQU off(SI), a;              \
	VGF2P8AFFINEQB $0, matrix, a, a; \
	VPXOR off(DI), a, a;             \
	VMOVDQU a, off(DI)

TEXT ·addMulGFNI(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), CX
	MOVQ matrix+24(FP), DX
	VPBROADCASTQ (DX), Y0
	CMPQ CX, $128
	JB gfniTail
gfniLoop:
	GFNI_BLOCK(0, Y0, Y1)
	GFNI_BLOCK(32, Y0, Y2)
	GFNI_BLOCK(64, Y0, Y3)
	GFNI_BLOCK(96, Y0, Y4)
	ADDQ $128, SI
	ADDQ $128, DI
	SUBQ $128, CX
	CMPQ CX, $128
	JAE gfniLoop
gfniTail:
	CMPQ CX, $32
	JB gfniLast
	GFNI_BLOCK(0, Y0, Y1)
	ADDQ $32, SI
	ADDQ $32, DI
	SUBQ $32, CX
	JMP gfniTail
gfniLast:
	TESTQ CX, CX
	JZ gfniDone
	GFNI_BLOCK(0, X0, X1)
gfniDone:
	VZEROUPPER
	RET
