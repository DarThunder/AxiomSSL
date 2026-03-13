/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#include "chacha20.h"
#include <emmintrin.h>
#include <immintrin.h>
#include <stdio.h>
#include <string.h>

static chacha20_ctx DUMMY_CTX __attribute__((aligned(64))) = {0};

typedef union {
  __m128i reg;
  int array[4];
} m128i_view_t;

void print_m128i_epi32(const char *name, __m128i reg) {
  m128i_view_t view;

  view.reg = reg;

  printf("%s: [ %d, %d, %d, %d ]\n", name, view.array[0], view.array[1],
         view.array[2], view.array[3]);
}

#define _mm_rotl_epi32(x, n)                                                   \
  _mm_or_si128(_mm_slli_epi32(x, n), _mm_srli_epi32(x, 32 - n))

#define _mm_shuffle_diagonal_epi32(data, imm)                                  \
  do {                                                                         \
    __asm__ volatile("pshufd %1, %0, %0\n\t" : "+x"(data) : "i"(imm));         \
  } while (0);

#define chacha20_shuffle()                                                     \
  do {                                                                         \
    _mm_shuffle_diagonal_epi32(b, 0x39);                                       \
    _mm_shuffle_diagonal_epi32(c, 0x4E);                                       \
    _mm_shuffle_diagonal_epi32(d, 0x93);                                       \
  } while (0);

#define chacha20_anti_shuffle()                                                \
  do {                                                                         \
    _mm_shuffle_diagonal_epi32(b, 0x93);                                       \
    _mm_shuffle_diagonal_epi32(c, 0x4E);                                       \
    _mm_shuffle_diagonal_epi32(d, 0x39);                                       \
  } while (0);

#define chacha20_quarter_round()                                               \
  do {                                                                         \
    a = _mm_add_epi32(a, b);                                                   \
    d = _mm_xor_si128(d, a);                                                   \
    d = _mm_rotl_epi32(d, 16);                                                 \
                                                                               \
    c = _mm_add_epi32(c, d);                                                   \
    b = _mm_xor_si128(b, c);                                                   \
    b = _mm_rotl_epi32(b, 12);                                                 \
                                                                               \
    a = _mm_add_epi32(a, b);                                                   \
    d = _mm_xor_si128(d, a);                                                   \
    d = _mm_rotl_epi32(d, 8);                                                  \
                                                                               \
    c = _mm_add_epi32(c, d);                                                   \
    b = _mm_xor_si128(b, c);                                                   \
    b = _mm_rotl_epi32(b, 7);                                                  \
  } while (0);

#define chacha20_round()                                                       \
  do {                                                                         \
    chacha20_quarter_round();                                                  \
    chacha20_shuffle();                                                        \
    chacha20_quarter_round();                                                  \
    chacha20_anti_shuffle();                                                   \
  } while (0);

#define chacha20_rounds()                                                      \
  do {                                                                         \
    chacha20_round();                                                          \
    chacha20_round();                                                          \
    chacha20_round();                                                          \
    chacha20_round();                                                          \
    chacha20_round();                                                          \
    chacha20_round();                                                          \
    chacha20_round();                                                          \
    chacha20_round();                                                          \
    chacha20_round();                                                          \
    chacha20_round();                                                          \
  } while (0);

#define chacha20_blocks()                                                      \
  do {                                                                         \
    __m128i *state_ptr = (__m128i *)state_volatile;                            \
    register __m128i a asm("xmm0") = _mm_load_si128(state_ptr + 0);            \
    register __m128i b asm("xmm1") = _mm_load_si128(state_ptr + 1);            \
    register __m128i c asm("xmm2") = _mm_load_si128(state_ptr + 2);            \
    register __m128i d asm("xmm3") = _mm_load_si128(state_ptr + 3);            \
                                                                               \
    chacha20_rounds();                                                         \
                                                                               \
    *(state_ptr + 0) = _mm_add_epi32(*(state_ptr + 0), a);                     \
    *(state_ptr + 1) = _mm_add_epi32(*(state_ptr + 1), b);                     \
    *(state_ptr + 2) = _mm_add_epi32(*(state_ptr + 2), c);                     \
    *(state_ptr + 3) = _mm_add_epi32(*(state_ptr + 3), d);                     \
  } while (0);

#define chacha20_xor_block(ks, in)                                             \
  do {                                                                         \
    __m128i *ks_ptr = (__m128i *)ks;                                           \
    __m128i *in_ptr = (__m128i *)in;                                           \
                                                                               \
    for (int i = 0; i < 4; i++) {                                              \
      __m128i k = _mm_load_si128(ks_ptr + i);                                  \
      __m128i d = _mm_loadu_si128(in_ptr + i);                                 \
      __m128i r = _mm_xor_si128(k, d);                                         \
      _mm_storeu_si128(in_ptr + i, r);                                         \
    }                                                                          \
  } while (0);

void operate(chacha20_ctx *ctx) {
  uint8_t *data_in = ctx->in;
  uint32_t state_volatile[16];
  int full_groups = ctx->len / 64;
  size_t remainder = ctx->len % 64;

  while (full_groups--) {
    memcpy(state_volatile, ctx->state, 64);
    chacha20_blocks();
    chacha20_xor_block(state_volatile, data_in);
    data_in += 64;
    ctx->state[12]++;
  }

  while (remainder) {
    memcpy(state_volatile, ctx->state, 64);
    chacha20_blocks();

    uint8_t *keystream_byte = (uint8_t *)state_volatile;
    size_t offset = 0;

    for (size_t i = 0; i < remainder; i++) {
      data_in[offset + i] = data_in[offset + i] ^ keystream_byte[offset + i];
    }
    break;
  }
  ctx->state[12] = 0;
}

uint8_t chacha20_wrapper(chacha20_ctx *ctx) {
  uint8_t result_code = CHACHA20_SUCCESS;
  if (!ctx || !ctx->in || ctx->len == 0 || !ctx->out) {
    result_code = CHACHA20_INVALID_ARGUMENT;
  }
  chacha20_ctx *ctx_base = (result_code == CHACHA20_SUCCESS) ? ctx : &DUMMY_CTX;
  operate(ctx_base);
  return result_code;
}

uint8_t chacha20_encrypt(chacha20_ctx *ctx) { return chacha20_wrapper(ctx); }

uint8_t chacha20_decrypt(chacha20_ctx *ctx) { return chacha20_wrapper(ctx); }