/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#include "aes.h"
#include "rng.h"
#include <stdio.h>
#include <string.h>

extern void aes_encrypt_1x_kernel(aes_ctx *ctx, __m128i *data);
extern void aes_encrypt_12x_kernel(aes_ctx *ctx, void *unused, __m128i *data,
                                   __m128i *end);

#define EXPAND_KEY_STEP(rcon_val)                                              \
  do {                                                                         \
    key_gen = _mm_aeskeygenassist_si128(prev_key, rcon_val);                   \
    key_gen = _mm_shuffle_epi32(key_gen, 0xFF);                                \
    shifted = _mm_slli_si128(prev_key, 4);                                     \
    prev_key = _mm_xor_si128(prev_key, shifted);                               \
    shifted = _mm_slli_si128(shifted, 4);                                      \
    prev_key = _mm_xor_si128(prev_key, shifted);                               \
    shifted = _mm_slli_si128(shifted, 4);                                      \
    prev_key = _mm_xor_si128(prev_key, shifted);                               \
    prev_key = _mm_xor_si128(prev_key, key_gen);                               \
    push_bytes(curr++, &prev_key);                                             \
  } while (0)

#define AES_ENCRYPT_BLOCK(curr, round_keys)                                    \
  do {                                                                         \
    register __m128i key0 asm("xmm0") = *(round_keys + 0);                     \
    register __m128i b asm("xmm1") = _mm_xor_si128(*curr, key0);               \
                                                                               \
    key0 = *(round_keys + 1);                                                  \
    b = _mm_aesenc_si128(b, key0);                                             \
    key0 = *(round_keys + 2);                                                  \
    b = _mm_aesenc_si128(b, key0);                                             \
    key0 = *(round_keys + 3);                                                  \
    b = _mm_aesenc_si128(b, key0);                                             \
    key0 = *(round_keys + 4);                                                  \
    b = _mm_aesenc_si128(b, key0);                                             \
    key0 = *(round_keys + 5);                                                  \
    b = _mm_aesenc_si128(b, key0);                                             \
    key0 = *(round_keys + 6);                                                  \
    b = _mm_aesenc_si128(b, key0);                                             \
    key0 = *(round_keys + 7);                                                  \
    b = _mm_aesenc_si128(b, key0);                                             \
    key0 = *(round_keys + 8);                                                  \
    b = _mm_aesenc_si128(b, key0);                                             \
    key0 = *(round_keys + 9);                                                  \
    b = _mm_aesenc_si128(b, key0);                                             \
                                                                               \
    key0 = *(round_keys + 10);                                                 \
    *curr = _mm_aesenclast_si128(b, key0);                                     \
  } while (0)

#ifdef __VAES__
#define AES_ENCRYPT_ROUND_INSANE()                                             \
  do {                                                                         \
    b1 = _mm256_aesenc_epi128(b1, key0);                                       \
    b5 = _mm256_aesenc_epi128(b5, key1);                                       \
    b9 = _mm256_aesenc_epi128(b9, key2);                                       \
    b2 = _mm256_aesenc_epi128(b2, key0);                                       \
    b6 = _mm256_aesenc_epi128(b6, key1);                                       \
    b10 = _mm256_aesenc_epi128(b10, key2);                                     \
    b3 = _mm256_aesenc_epi128(b3, key0);                                       \
    b7 = _mm256_aesenc_epi128(b7, key1);                                       \
    b11 = _mm256_aesenc_epi128(b11, key2);                                     \
    b4 = _mm256_aesenc_epi128(b4, key0);                                       \
    b8 = _mm256_aesenc_epi128(b8, key1);                                       \
    b12 = _mm256_aesenc_epi128(b12, key2);                                     \
  } while (0)

#define AES_ENCRYPT_BLOCKS_INSANE(round_keys)                                  \
  do {                                                                         \
    register __m256i key0 asm("ymm0") =                                        \
        _mm256_broadcastsi128_si256(*(round_keys + 0));                        \
    register __m256i key1 asm("ymm1") =                                        \
        _mm256_broadcastsi128_si256(*(round_keys + 0));                        \
    register __m256i key2 asm("ymm2") =                                        \
        _mm256_broadcastsi128_si256(*(round_keys + 0));                        \
                                                                               \
    register __m256i b1 asm("ymm3") = _mm256_xor_si256(                        \
        _mm256_load_si256((__m256i const *)(curr + 0)), key0);                 \
    register __m256i b5 asm("ymm7") = _mm256_xor_si256(                        \
        _mm256_load_si256((__m256i const *)(curr + 8)), key1);                 \
    register __m256i b9 asm("ymm11") = _mm256_xor_si256(                       \
        _mm256_load_si256((__m256i const *)(curr + 16)), key2);                \
    register __m256i b2 asm("ymm4") = _mm256_xor_si256(                        \
        _mm256_load_si256((__m256i const *)(curr + 2)), key0);                 \
    register __m256i b6 asm("ymm8") = _mm256_xor_si256(                        \
        _mm256_load_si256((__m256i const *)(curr + 10)), key1);                \
    register __m256i b10 asm("ymm12") = _mm256_xor_si256(                      \
        _mm256_load_si256((__m256i const *)(curr + 18)), key2);                \
    register __m256i b3 asm("ymm5") = _mm256_xor_si256(                        \
        _mm256_load_si256((__m256i const *)(curr + 4)), key0);                 \
    register __m256i b7 asm("ymm9") = _mm256_xor_si256(                        \
        _mm256_load_si256((__m256i const *)(curr + 12)), key1);                \
    register __m256i b11 asm("ymm13") = _mm256_xor_si256(                      \
        _mm256_load_si256((__m256i const *)(curr + 20)), key2);                \
    register __m256i b4 asm("ymm6") = _mm256_xor_si256(                        \
        _mm256_load_si256((__m256i const *)(curr + 6)), key0);                 \
    register __m256i b8 asm("ymm10") = _mm256_xor_si256(                       \
        _mm256_load_si256((__m256i const *)(curr + 14)), key1);                \
    register __m256i b12 asm("ymm14") = _mm256_xor_si256(                      \
        _mm256_load_si256((__m256i const *)(curr + 22)), key2);                \
                                                                               \
    key0 = _mm256_broadcastsi128_si256(*(round_keys + 1));                     \
    key1 = _mm256_broadcastsi128_si256(*(round_keys + 1));                     \
    key2 = _mm256_broadcastsi128_si256(*(round_keys + 1));                     \
    AES_ENCRYPT_ROUND_INSANE();                                                \
    key0 = _mm256_broadcastsi128_si256(*(round_keys + 2));                     \
    key1 = _mm256_broadcastsi128_si256(*(round_keys + 2));                     \
    key2 = _mm256_broadcastsi128_si256(*(round_keys + 2));                     \
    AES_ENCRYPT_ROUND_INSANE();                                                \
    key0 = _mm256_broadcastsi128_si256(*(round_keys + 3));                     \
    key1 = _mm256_broadcastsi128_si256(*(round_keys + 3));                     \
    key2 = _mm256_broadcastsi128_si256(*(round_keys + 3));                     \
    AES_ENCRYPT_ROUND_INSANE();                                                \
    key0 = _mm256_broadcastsi128_si256(*(round_keys + 4));                     \
    key1 = _mm256_broadcastsi128_si256(*(round_keys + 4));                     \
    key2 = _mm256_broadcastsi128_si256(*(round_keys + 4));                     \
    AES_ENCRYPT_ROUND_INSANE();                                                \
    key0 = _mm256_broadcastsi128_si256(*(round_keys + 5));                     \
    key1 = _mm256_broadcastsi128_si256(*(round_keys + 5));                     \
    key2 = _mm256_broadcastsi128_si256(*(round_keys + 5));                     \
    AES_ENCRYPT_ROUND_INSANE();                                                \
    key0 = _mm256_broadcastsi128_si256(*(round_keys + 6));                     \
    key1 = _mm256_broadcastsi128_si256(*(round_keys + 6));                     \
    key2 = _mm256_broadcastsi128_si256(*(round_keys + 6));                     \
    AES_ENCRYPT_ROUND_INSANE();                                                \
    key0 = _mm256_broadcastsi128_si256(*(round_keys + 7));                     \
    key1 = _mm256_broadcastsi128_si256(*(round_keys + 7));                     \
    key2 = _mm256_broadcastsi128_si256(*(round_keys + 7));                     \
    AES_ENCRYPT_ROUND_INSANE();                                                \
    key0 = _mm256_broadcastsi128_si256(*(round_keys + 8));                     \
    key1 = _mm256_broadcastsi128_si256(*(round_keys + 8));                     \
    key2 = _mm256_broadcastsi128_si256(*(round_keys + 8));                     \
    AES_ENCRYPT_ROUND_INSANE();                                                \
    key0 = _mm256_broadcastsi128_si256(*(round_keys + 9));                     \
    key1 = _mm256_broadcastsi128_si256(*(round_keys + 9));                     \
    key2 = _mm256_broadcastsi128_si256(*(round_keys + 9));                     \
    AES_ENCRYPT_ROUND_INSANE();                                                \
                                                                               \
    key0 = _mm256_broadcastsi128_si256(*(round_keys + 10));                    \
    key1 = _mm256_broadcastsi128_si256(*(round_keys + 10));                    \
    key2 = _mm256_broadcastsi128_si256(*(round_keys + 10));                    \
                                                                               \
    _mm256_store_si256((__m256i *)(curr + 0),                                  \
                       _mm256_aesenclast_epi128(b1, key0));                    \
    _mm256_store_si256((__m256i *)(curr + 2),                                  \
                       _mm256_aesenclast_epi128(b2, key0));                    \
    _mm256_store_si256((__m256i *)(curr + 4),                                  \
                       _mm256_aesenclast_epi128(b3, key0));                    \
    _mm256_store_si256((__m256i *)(curr + 6),                                  \
                       _mm256_aesenclast_epi128(b4, key0));                    \
                                                                               \
    _mm256_store_si256((__m256i *)(curr + 8),                                  \
                       _mm256_aesenclast_epi128(b5, key1));                    \
    _mm256_store_si256((__m256i *)(curr + 10),                                 \
                       _mm256_aesenclast_epi128(b6, key1));                    \
    _mm256_store_si256((__m256i *)(curr + 12),                                 \
                       _mm256_aesenclast_epi128(b7, key1));                    \
    _mm256_store_si256((__m256i *)(curr + 14),                                 \
                       _mm256_aesenclast_epi128(b8, key1));                    \
                                                                               \
    _mm256_store_si256((__m256i *)(curr + 16),                                 \
                       _mm256_aesenclast_epi128(b9, key2));                    \
    _mm256_store_si256((__m256i *)(curr + 18),                                 \
                       _mm256_aesenclast_epi128(b10, key2));                   \
    _mm256_store_si256((__m256i *)(curr + 20),                                 \
                       _mm256_aesenclast_epi128(b11, key2));                   \
    _mm256_store_si256((__m256i *)(curr + 22),                                 \
                       _mm256_aesenclast_epi128(b12, key2));                   \
                                                                               \
    curr += 24;                                                                \
  } while (0);
#endif

#define AES_XOR_BLOCKS()                                                       \
  do {                                                                         \
    register __m256i n0 asm("ymm0") =                                          \
        _mm256_loadu_si256((__m256i *)(ecb_ctx.data + 0));                     \
    register __m256i n1 asm("ymm2") =                                          \
        _mm256_loadu_si256((__m256i *)(ecb_ctx.data + 2));                     \
    register __m256i n2 asm("ymm4") =                                          \
        _mm256_loadu_si256((__m256i *)(ecb_ctx.data + 4));                     \
    register __m256i n3 asm("ymm6") =                                          \
        _mm256_loadu_si256((__m256i *)(ecb_ctx.data + 6));                     \
    register __m256i n4 asm("ymm8") =                                          \
        _mm256_loadu_si256((__m256i *)(ecb_ctx.data + 8));                     \
    register __m256i n5 asm("ymm10") =                                         \
        _mm256_loadu_si256((__m256i *)(ecb_ctx.data + 10));                    \
    register __m256i n6 asm("ymm12") =                                         \
        _mm256_loadu_si256((__m256i *)(ecb_ctx.data + 12));                    \
    register __m256i n7 asm("ymm14") =                                         \
        _mm256_loadu_si256((__m256i *)(ecb_ctx.data + 14));                    \
                                                                               \
    register __m256i d0 asm("ymm1") =                                          \
        _mm256_loadu_si256((__m256i *)(data + 0));                             \
    register __m256i d1 asm("ymm3") =                                          \
        _mm256_loadu_si256((__m256i *)(data + 2));                             \
    register __m256i d2 asm("ymm5") =                                          \
        _mm256_loadu_si256((__m256i *)(data + 4));                             \
    register __m256i d3 asm("ymm7") =                                          \
        _mm256_loadu_si256((__m256i *)(data + 6));                             \
    register __m256i d4 asm("ymm9") =                                          \
        _mm256_loadu_si256((__m256i *)(data + 8));                             \
    register __m256i d5 asm("ymm11") =                                         \
        _mm256_loadu_si256((__m256i *)(data + 10));                            \
    register __m256i d6 asm("ymm13") =                                         \
        _mm256_loadu_si256((__m256i *)(data + 12));                            \
    register __m256i d7 asm("ymm15") =                                         \
        _mm256_loadu_si256((__m256i *)(data + 14));                            \
                                                                               \
    n0 = _mm256_xor_si256(n0, d0);                                             \
    n1 = _mm256_xor_si256(n1, d1);                                             \
    n2 = _mm256_xor_si256(n2, d2);                                             \
    n3 = _mm256_xor_si256(n3, d3);                                             \
    n4 = _mm256_xor_si256(n4, d4);                                             \
    n5 = _mm256_xor_si256(n5, d5);                                             \
    n6 = _mm256_xor_si256(n6, d6);                                             \
    n7 = _mm256_xor_si256(n7, d7);                                             \
                                                                               \
    _mm256_storeu_si256((__m256i *)(data + 0 * 32), n0);                       \
    _mm256_storeu_si256((__m256i *)(data + 1 * 32), n1);                       \
    _mm256_storeu_si256((__m256i *)(data + 2 * 32), n2);                       \
    _mm256_storeu_si256((__m256i *)(data + 3 * 32), n3);                       \
    _mm256_storeu_si256((__m256i *)(data + 4 * 32), n4);                       \
    _mm256_storeu_si256((__m256i *)(data + 5 * 32), n5);                       \
    _mm256_storeu_si256((__m256i *)(data + 6 * 32), n6);                       \
    _mm256_storeu_si256((__m256i *)(data + 7 * 32), n7);                       \
    ecb_ctx.data += 16;                                                        \
    data += 16;                                                                \
  } while (0);

static inline bool generate_nonces(aes_ctx *ctx, bool gcm) {
  if (!ctx || ctx->blocks == 0) {
    return false;
  }

  nonces_dlc *nonces_ctx = _mm_malloc(sizeof(nonces_dlc), 64);
  if (!nonces_ctx)
    return false;

  nonces_ctx->blocks = _mm_malloc(sizeof(__m128i) * ctx->blocks, 16);
  if (!nonces_ctx->blocks) {
    _mm_free(nonces_ctx);
    return false;
  }

  __m128i nonce;
  if (!get_random_aes_block(&nonce)) {
    _mm_free(nonces_ctx->blocks);
    _mm_free(nonces_ctx);
    return false;
  }

  int i = ctx->blocks;
  uint32_t counter = gcm ? 1 : 0;
  const __m128i nonce_base = _mm_and_si128(
      nonce, _mm_set_epi32(0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x00000000));

  while (i--) {
    __m128i counter_part = _mm_set_epi32(0, 0, 0, counter++);
    nonces_ctx->blocks[i] = _mm_or_si128(nonce_base, counter_part);
  }

  if (gcm)
    nonces_ctx->extra = 0;
  ctx->extra = nonces_ctx;
  return true;
}

static inline __m128i byteswap128(__m128i x) {
  const __m128i shuf =
      _mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);
  return _mm_shuffle_epi8(x, shuf);
}

static inline __m128i gf_mul_clmul(__m128i X_be, __m128i H_be) {
  __m128i X = byteswap128(X_be);
  __m128i H = byteswap128(H_be);

  __m128i z0 = _mm_clmulepi64_si128(X, H, 0x00);
  __m128i z2 = _mm_clmulepi64_si128(X, H, 0x11);
  __m128i z1a = _mm_clmulepi64_si128(X, H, 0x10);
  __m128i z1b = _mm_clmulepi64_si128(X, H, 0x01);
  __m128i z1 = _mm_xor_si128(z1a, z1b);

  __m128i z1_lo_shift = _mm_slli_si128(z1, 8);
  __m128i z1_hi_shift = _mm_srli_si128(z1, 8);

  __m128i prod_lo = _mm_xor_si128(z0, z1_lo_shift);
  __m128i prod_hi = _mm_xor_si128(z2, z1_hi_shift);

  __m128i v = prod_hi;
  __m128i v_shl1 = _mm_slli_epi64(v, 1);
  __m128i carry1 = _mm_srli_epi64(v, 63);
  carry1 = _mm_slli_si128(carry1, 8);
  __m128i v_shl1_full = _mm_xor_si128(v_shl1, carry1);

  __m128i v_shl2 = _mm_slli_epi64(v, 2);
  __m128i carry2 = _mm_srli_epi64(v, 62);
  carry2 = _mm_slli_si128(carry2, 8);
  __m128i v_shl2_full = _mm_xor_si128(v_shl2, carry2);

  __m128i v_shl7 = _mm_slli_epi64(v, 7);
  __m128i carry7 = _mm_srli_epi64(v, 57);
  carry7 = _mm_slli_si128(carry7, 8);
  __m128i v_shl7_full = _mm_xor_si128(v_shl7, carry7);

  __m128i tmp_high = _mm_srli_epi64(v, 63);
  __m128i msb_high = _mm_srli_si128(tmp_high, 8);
  __m128i msb_mask = _mm_cmpeq_epi8(msb_high, _mm_setzero_si128());
  msb_mask = _mm_andnot_si128(msb_mask, _mm_set1_epi8((char)0xFF));

  const __m128i E1_le =
      _mm_setr_epi8((char)0xE1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
  __m128i e1_apply = _mm_and_si128(E1_le, msb_mask);

  __m128i fold = _mm_xor_si128(v_shl1_full, v_shl2_full);
  fold = _mm_xor_si128(fold, v_shl7_full);
  fold = _mm_xor_si128(fold, e1_apply);

  __m128i res_le = _mm_xor_si128(prod_lo, fold);

  __m128i res_be = byteswap128(res_le);
  return res_be;
}

uint8_t *ctx_extract_plaintext(const aes_ctx *ctx) {
  uint8_t *copy = malloc(ctx->original_len);
  if (!copy)
    return NULL;
  memcpy(copy, ctx->data, ctx->original_len);
  return copy;
}

void aes_generate_iv(aes_ctx *ctx) {
  nonce_dlc *iv_ctx = _mm_malloc(sizeof(nonce_dlc), 16);
  get_random_aes_block(&iv_ctx->iv);
  ctx->extra = iv_ctx;
}

void aes_generate_nonces(aes_ctx *ctx) { generate_nonces(ctx, false); }

void aes_generate_gcm_nonces(aes_ctx *ctx) {
  if (generate_nonces(ctx, true))
    return;

  nonces_dlc *nonces_ctx = (nonces_dlc *)ctx->extra;
  if (nonces_ctx->extra) {
    free(nonces_ctx->extra);
  }

  gcm_dlc *h = malloc(sizeof(gcm_dlc));
  if (!h) {
    free(nonces_ctx->extra);
    return;
  }

  h->h = _mm_setzero_si128();
  AES_ENCRYPT_BLOCK(&h->h, ctx->round_keys);

  nonces_ctx->extra = h;
}

void aes_add_padding(aes_ctx *ctx, const uint8_t *input,
                     const size_t input_len) {
  size_t padding_len = 16 - (input_len % 16);
  padding_len = (padding_len == 0) ? 16 : padding_len;
  size_t padded_len = input_len + padding_len;
  size_t num_blocks = padded_len / 16;

  init(ctx, num_blocks);
  ctx->original_len = input_len;

  uint8_t *padded_data = aligned_alloc(16, padded_len);
  if (!padded_data)
    return;

  memcpy(padded_data, input, input_len);
  memset(padded_data + input_len, (uint8_t)padding_len, padding_len);

  for (size_t i = 0; i < num_blocks; i++) {
    push(&ctx->data[i], padded_data + i * 16);
    ctx->blocks++;
  }

  free(padded_data);
}

void ghash_update(__m128i *state, __m128i *h, __m128i *data) {
  register __m128i h0 asm("xmm0") = *h;
  register __m128i x asm("xmm1") = *state;
  register __m128i b asm("xmm2") = *data;

  x = _mm_xor_si128(x, b);
  x = gf_mul_clmul(x, h0);

  *state = x;
}

void aes_key_expansion(aes_ctx *ctx, const uint8_t *key) {
  __m128i *curr = ctx->round_keys;
  push(curr++, key);
  __m128i prev_key = _mm_setzero_si128();
  __m128i key_gen = _mm_setzero_si128();
  __m128i shifted = _mm_setzero_si128();
  EXPAND_KEY_STEP(0x01);
  EXPAND_KEY_STEP(0x02);
  EXPAND_KEY_STEP(0x04);
  EXPAND_KEY_STEP(0x08);
  EXPAND_KEY_STEP(0x10);
  EXPAND_KEY_STEP(0x20);
  EXPAND_KEY_STEP(0x40);
  EXPAND_KEY_STEP(0x80);
  EXPAND_KEY_STEP(0x1B);
  EXPAND_KEY_STEP(0x36);
}

inline void aes_decrypt_block(__m128i *block, __m128i *round_keys) {
  __m128i *key_ptr = round_keys + 10;
  *block = _mm_xor_si128(*block, *key_ptr--);
  *block = _mm_aesdec_si128(*block, _mm_aesimc_si128(*key_ptr--));
  *block = _mm_aesdec_si128(*block, _mm_aesimc_si128(*key_ptr--));
  *block = _mm_aesdec_si128(*block, _mm_aesimc_si128(*key_ptr--));
  *block = _mm_aesdec_si128(*block, _mm_aesimc_si128(*key_ptr--));
  *block = _mm_aesdec_si128(*block, _mm_aesimc_si128(*key_ptr--));
  *block = _mm_aesdec_si128(*block, _mm_aesimc_si128(*key_ptr--));
  *block = _mm_aesdec_si128(*block, _mm_aesimc_si128(*key_ptr--));
  *block = _mm_aesdec_si128(*block, _mm_aesimc_si128(*key_ptr--));
  *block = _mm_aesdec_si128(*block, _mm_aesimc_si128(*key_ptr--));
  *block = _mm_aesdeclast_si128(*block, *key_ptr);
}

bool aes_cbc_encrypt(aes_ctx *ctx) {
  if (!ctx || !ctx->data || !ctx->extra)
    return false;

  __m128i prev = ((nonce_dlc *)ctx->extra)->iv;
  __m128i *curr = ctx->data;
  int blocks_remaining = ctx->blocks;

  while (blocks_remaining--) {
    __m128i block = _mm_xor_si128(*curr, prev);
    AES_ENCRYPT_BLOCK(&block, ctx->round_keys);
    *curr++ = block;
    prev = block;
  }

  return true;
}

bool aes_cbc_decrypt(aes_ctx *ctx) {
  if (!ctx || !ctx->data)
    return false;

  __m128i prev = ((nonce_dlc *)ctx->extra)->iv;
  __m128i *curr = ctx->data;
  int size = ctx->blocks;
  while (size--) {
    __m128i og = *curr;
    aes_decrypt_block(curr, ctx->round_keys);
    *curr = _mm_xor_si128(*curr, prev);
    prev = og;
    curr++;
  }

  return true;
}

bool aes_ecb_encrypt(aes_ctx *ctx) {
  if (!ctx || !ctx->data)
    return false;

  __m128i *curr = ctx->data;
  int group_blocks;
  int remain_blocks;

#ifdef __VAES__
  group_blocks = ctx->blocks / 24;
  remain_blocks = ctx->blocks % 24;
#else
  group_blocks = ctx->blocks / 12;
  remain_blocks = ctx->blocks % 12;
#endif

  __m128i *end = ctx->data + ctx->blocks;

  while (group_blocks--) {
#ifdef __VAES__
    _mm_prefetch((const char *)(curr + 48), _MM_HINT_T0);
    AES_ENCRYPT_BLOCKS_INSANE(ctx->round_keys);
#else
    _mm_prefetch((const char *)(curr + 24), _MM_HINT_T0);
    aes_encrypt_12x_kernel(ctx, NULL, curr, end);
    curr += 12;
#endif
  }

  while (remain_blocks--) {
    _mm_prefetch((const char *)(curr + 1), _MM_HINT_T0);
    aes_encrypt_1x_kernel(ctx, curr);
    curr++;
  }
  return true;
}

bool aes_ecb_decrypt(aes_ctx *ctx) {
  if (!ctx || !ctx->data)
    return 0;

  __m128i *curr = ctx->data;
  int size = ctx->blocks;
  while (size--) {
    aes_decrypt_block(curr++, ctx->round_keys);
  }

  return true;
}

bool aes_ctr_apply(aes_ctx *ctx) {
  if (!ctx || !ctx->data || !ctx->extra)
    return false;

  __m128i *data = (__m128i *)ctx->data;
  int full_groups = ctx->blocks / 32;
  int remainder = ctx->blocks % 32;

  aes_ctx ecb_ctx = {.data = ((nonces_dlc *)ctx->extra)->blocks,
                     .blocks = full_groups,
                     .round_keys = ctx->round_keys};
  aes_ecb_encrypt(&ecb_ctx);

  while (full_groups--) {
    AES_XOR_BLOCKS()
    AES_XOR_BLOCKS()
  }

  while (remainder--) {
    *data = _mm_xor_si128(*ecb_ctx.data++, *data);
    data++;
  }

  // release(&ecb_ctx);

  return true;
}

bool aes_ctr_encrypt(aes_ctx *ctx) {
  if (aes_ctr_apply(ctx)) {
    return true;
  }
  return false;
}

bool aes_ctr_decrypt(aes_ctx *ctx) {
  if (aes_ctr_apply(ctx)) {
    return true;
  }
  return false;
}

bool aes_gcm_encrypt(aes_ctx *ctx) {
  aes_ctr_apply(ctx);
  return true;
}

bool aes_gcm_decrypt(aes_ctx *ctx) {
  if (aes_ctr_apply(ctx)) {
    return true;
  }
  return false;
}