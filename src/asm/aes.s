/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

.intel_syntax noprefix
.text
.p2align 5
.globl aes_encrypt_1x_kernel
.type aes_encrypt_1x_kernel, @function
.p2align 6
.globl aes_encrypt_12x_kernel
.type aes_encrypt_12x_kernel, @function

aes_encrypt_12x_kernel:
    mov	rdx, QWORD PTR 8[rdi]
	prefetcht0	[rcx]
	add	rcx, 192
	vmovdqa	xmm1, XMMWORD PTR [rdx]
	vmovdqa	xmm2, XMMWORD PTR 16[rdx]
	vpxor	xmm3, xmm1, XMMWORD PTR -576[rcx]
	vpxor	xmm0, xmm1, XMMWORD PTR -560[rcx]
	vpxor	xmm12, xmm1, XMMWORD PTR -544[rcx]
	vpxor	xmm11, xmm1, XMMWORD PTR -528[rcx]
	vpxor	xmm10, xmm1, XMMWORD PTR -512[rcx]
	vpxor	xmm9, xmm1, XMMWORD PTR -496[rcx]
	vpxor	xmm8, xmm1, XMMWORD PTR -480[rcx]
	vpxor	xmm7, xmm1, XMMWORD PTR -464[rcx]
	vpxor	xmm6, xmm1, XMMWORD PTR -448[rcx]
	vpxor	xmm5, xmm1, XMMWORD PTR -432[rcx]
	vpxor	xmm4, xmm1, XMMWORD PTR -416[rcx]
	vpxor	xmm1, xmm1, XMMWORD PTR -400[rcx]
	vmovdqa	xmm13, XMMWORD PTR 48[rdx]
	vaesenc	xmm3, xmm3, xmm2
	vaesenc	xmm0, xmm0, xmm2
	vaesenc	xmm12, xmm12, xmm2
	vaesenc	xmm11, xmm11, xmm2
	vaesenc	xmm10, xmm10, xmm2
	vaesenc	xmm9, xmm9, xmm2
	vaesenc	xmm8, xmm8, xmm2
	vaesenc	xmm7, xmm7, xmm2
	vaesenc	xmm6, xmm6, xmm2
	vaesenc	xmm5, xmm5, xmm2
	vaesenc	xmm4, xmm4, xmm2
	vaesenc	xmm1, xmm1, xmm2
	vmovdqa	xmm2, XMMWORD PTR 32[rdx]
	vaesenc	xmm4, xmm4, xmm2
	vaesenc	xmm3, xmm3, xmm2
	vaesenc	xmm0, xmm0, xmm2
	vaesenc	xmm12, xmm12, xmm2
	vaesenc	xmm11, xmm11, xmm2
	vaesenc	xmm10, xmm10, xmm2
	vaesenc	xmm9, xmm9, xmm2
	vaesenc	xmm8, xmm8, xmm2
	vaesenc	xmm7, xmm7, xmm2
	vaesenc	xmm6, xmm6, xmm2
	vaesenc	xmm5, xmm5, xmm2
	vaesenc	xmm1, xmm1, xmm2
	vaesenc	xmm0, xmm0, xmm13
	vaesenc	xmm2, xmm3, xmm13
	vaesenc	xmm1, xmm1, xmm13
	vaesenc	xmm3, xmm4, xmm13
	vaesenc	xmm12, xmm12, xmm13
	vaesenc	xmm11, xmm11, xmm13
	vaesenc	xmm10, xmm10, xmm13
	vaesenc	xmm9, xmm9, xmm13
	vaesenc	xmm8, xmm8, xmm13
	vaesenc	xmm7, xmm7, xmm13
	vaesenc	xmm6, xmm6, xmm13
	vaesenc	xmm5, xmm5, xmm13
	vmovdqa	xmm13, XMMWORD PTR 64[rdx]
	vaesenc	xmm4, xmm0, xmm13
	vaesenc	xmm0, xmm1, xmm13
	vmovdqa	xmm1, XMMWORD PTR 80[rdx]
	vaesenc	xmm2, xmm2, xmm13
	vaesenc	xmm12, xmm12, xmm13
	vaesenc	xmm11, xmm11, xmm13
	vaesenc	xmm10, xmm10, xmm13
	vaesenc	xmm9, xmm9, xmm13
	vaesenc	xmm8, xmm8, xmm13
	vaesenc	xmm7, xmm7, xmm13
	vaesenc	xmm6, xmm6, xmm13
	vaesenc	xmm5, xmm5, xmm13
	vaesenc	xmm3, xmm3, xmm13
	vaesenc	xmm13, xmm2, xmm1
	vmovdqa	xmm2, XMMWORD PTR 96[rdx]
	vaesenc	xmm4, xmm4, xmm1
	vaesenc	xmm12, xmm12, xmm1
	vaesenc	xmm11, xmm11, xmm1
	vaesenc	xmm10, xmm10, xmm1
	vaesenc	xmm9, xmm9, xmm1
	vaesenc	xmm8, xmm8, xmm1
	vaesenc	xmm7, xmm7, xmm1
	vaesenc	xmm6, xmm6, xmm1
	vaesenc	xmm5, xmm5, xmm1
	vaesenc	xmm3, xmm3, xmm1
	vaesenc	xmm0, xmm0, xmm1
	vmovdqa	xmm1, XMMWORD PTR 112[rdx]
	vaesenc	xmm13, xmm13, xmm2
	vaesenc	xmm4, xmm4, xmm2
	vaesenc	xmm12, xmm12, xmm2
	vaesenc	xmm11, xmm11, xmm2
	vaesenc	xmm10, xmm10, xmm2
	vaesenc	xmm9, xmm9, xmm2
	vaesenc	xmm8, xmm8, xmm2
	vaesenc	xmm7, xmm7, xmm2
	vaesenc	xmm6, xmm6, xmm2
	vaesenc	xmm5, xmm5, xmm2
	vaesenc	xmm3, xmm3, xmm2
	vaesenc	xmm0, xmm0, xmm2
	vaesenc	xmm0, xmm0, xmm1
	vaesenc	xmm2, xmm3, xmm1
	vaesenc	xmm13, xmm13, xmm1
	vaesenc	xmm4, xmm4, xmm1
	vaesenc	xmm12, xmm12, xmm1
	vaesenc	xmm11, xmm11, xmm1
	vaesenc	xmm10, xmm10, xmm1
	vaesenc	xmm9, xmm9, xmm1
	vaesenc	xmm8, xmm8, xmm1
	vaesenc	xmm7, xmm7, xmm1
	vaesenc	xmm6, xmm6, xmm1
	vaesenc	xmm5, xmm5, xmm1
	vmovdqa	xmm1, XMMWORD PTR 128[rdx]
	vaesenc	xmm13, xmm13, xmm1
	vaesenc	xmm4, xmm4, xmm1
	vaesenc	xmm12, xmm12, xmm1
	vaesenc	xmm11, xmm11, xmm1
	vaesenc	xmm10, xmm10, xmm1
	vaesenc	xmm9, xmm9, xmm1
	vaesenc	xmm8, xmm8, xmm1
	vaesenc	xmm7, xmm7, xmm1
	vaesenc	xmm6, xmm6, xmm1
	vaesenc	xmm5, xmm5, xmm1
	vaesenc	xmm2, xmm2, xmm1
	vaesenc	xmm1, xmm0, xmm1
	vmovdqa	xmm0, XMMWORD PTR 144[rdx]
	vaesenc	xmm13, xmm13, xmm0
	vaesenc	xmm4, xmm4, xmm0
	vaesenc	xmm12, xmm12, xmm0
	vaesenc	xmm11, xmm11, xmm0
	vaesenc	xmm10, xmm10, xmm0
	vaesenc	xmm9, xmm9, xmm0
	vaesenc	xmm8, xmm8, xmm0
	vaesenc	xmm7, xmm7, xmm0
	vaesenc	xmm6, xmm6, xmm0
	vaesenc	xmm5, xmm5, xmm0
	vaesenc	xmm2, xmm2, xmm0
	vaesenc	xmm1, xmm1, xmm0
	vmovdqa	xmm0, XMMWORD PTR 160[rdx]
	vaesenclast	xmm13, xmm13, xmm0
	vaesenclast	xmm4, xmm4, xmm0
	vaesenclast	xmm12, xmm12, xmm0
	vaesenclast	xmm11, xmm11, xmm0
	vmovdqa	XMMWORD PTR -576[rcx], xmm13
	vmovdqa	XMMWORD PTR -560[rcx], xmm4
	vaesenclast	xmm10, xmm10, xmm0
	vaesenclast	xmm9, xmm9, xmm0
	vmovdqa	XMMWORD PTR -544[rcx], xmm12
	vmovdqa	XMMWORD PTR -528[rcx], xmm11
	vaesenclast	xmm8, xmm8, xmm0
	vaesenclast	xmm7, xmm7, xmm0
	vmovdqa	XMMWORD PTR -512[rcx], xmm10
	vmovdqa	XMMWORD PTR -496[rcx], xmm9
	vaesenclast	xmm6, xmm6, xmm0
	vaesenclast	xmm3, xmm5, xmm0
	vmovdqa	XMMWORD PTR -480[rcx], xmm8
	vmovdqa	XMMWORD PTR -464[rcx], xmm7
	vaesenclast	xmm2, xmm2, xmm0
	vaesenclast	xmm0, xmm1, xmm0
	vmovdqa	XMMWORD PTR -448[rcx], xmm6
	vmovdqa	XMMWORD PTR -432[rcx], xmm3
	vmovdqa	XMMWORD PTR -416[rcx], xmm2
	vmovdqa	XMMWORD PTR -400[rcx], xmm0
	cmp	rcx, r8

    vzeroupper
    ret
.size aes_encrypt_12x_kernel, .-aes_encrypt_12x_kernel

aes_encrypt_1x_kernel:
	mov	rax, QWORD PTR 8[rdi]
	vmovdqa	xmm0, XMMWORD PTR [rsi]
	add	rsi, 16
	prefetcht0	[rsi]
	vpxor	xmm0, xmm0, XMMWORD PTR [rax]
	vaesenc	xmm0, xmm0, XMMWORD PTR 16[rax]
	vaesenc	xmm0, xmm0, XMMWORD PTR 32[rax]
	vaesenc	xmm0, xmm0, XMMWORD PTR 48[rax]
	vaesenc	xmm0, xmm0, XMMWORD PTR 64[rax]
	vaesenc	xmm0, xmm0, XMMWORD PTR 80[rax]
	vaesenc	xmm0, xmm0, XMMWORD PTR 96[rax]
	vaesenc	xmm0, xmm0, XMMWORD PTR 112[rax]
	vaesenc	xmm0, xmm0, XMMWORD PTR 128[rax]
	vaesenc	xmm0, xmm0, XMMWORD PTR 144[rax]
	vaesenclast	xmm0, xmm0, XMMWORD PTR 160[rax]
	vmovdqa	XMMWORD PTR -16[rsi], xmm0

	vzeroupper
    ret
.size aes_encrypt_1x_kernel, .-aes_encrypt_1x_kernel