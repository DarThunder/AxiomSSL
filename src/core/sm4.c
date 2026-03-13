/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#include "sm4.h"
#include <stdio.h>
#include <string.h>

static inline uint32_t rotl(uint32_t x, int n) {
  return (x << n) | (x >> (32 - n));
}

static inline uint32_t linear_transform(uint32_t x) {
  return x ^ rotl(x, 2) ^ rotl(x, 10) ^ rotl(x, 18) ^ rotl(x, 24);
}

static inline uint32_t reverse_linear_transform(uint32_t x) {
  return x ^ rotl(x, 13) ^ rotl(x, 23);
}

static inline uint32_t permutation(uint32_t x, const sbox_ctx *sbox) {
  uint8_t b0 = (x >> 24) & 0xff;
  uint8_t b1 = (x >> 16) & 0xff;
  uint8_t b2 = (x >> 8) & 0xff;
  uint8_t b3 = x & 0xff;

  uint32_t after_sbox = (masked_sbox_lookup(sbox, b0) << 24) |
                        (masked_sbox_lookup(sbox, b1) << 16) |
                        (masked_sbox_lookup(sbox, b2) << 8) |
                        masked_sbox_lookup(sbox, b3);

  return linear_transform(after_sbox);
}

static inline uint32_t reverse_permutation(uint32_t x, const sbox_ctx *sbox) {
  uint8_t b0 = (x >> 24) & 0xff;
  uint8_t b1 = (x >> 16) & 0xff;
  uint8_t b2 = (x >> 8) & 0xff;
  uint8_t b3 = x & 0xff;

  uint32_t after_sbox = (masked_sbox_lookup(sbox, b0) << 24) |
                        (masked_sbox_lookup(sbox, b1) << 16) |
                        (masked_sbox_lookup(sbox, b2) << 8) |
                        masked_sbox_lookup(sbox, b3);

  return reverse_linear_transform(after_sbox);
}

bool add_data_raw(sm4_ctx *ctx, const uint8_t *data, size_t len_bytes) {
  if (len_bytes % 16 != 0)
    return false;
  ctx->blocks = len_bytes / 16;
  ctx->data = (uint32_t *)malloc(len_bytes);
  if (!ctx->data)
    return false;
  for (size_t i = 0; i < ctx->blocks * 4; i++) {
    size_t byte_index = i * 4;
    ctx->data[i] = ((uint32_t)data[byte_index] << 24) |
                   ((uint32_t)data[byte_index + 1] << 16) |
                   ((uint32_t)data[byte_index + 2] << 8) |
                   ((uint32_t)data[byte_index + 3]);
  }
  return true;
}

bool add_padding(sm4_ctx *ctx, const uint8_t *data, size_t len_bytes) {
  size_t pad_len = 16 - (len_bytes % 16);
  size_t padded_len_bytes = len_bytes + pad_len;

  uint8_t *padded = malloc(padded_len_bytes);
  if (!padded)
    return false;

  memcpy(padded, data, len_bytes);
  memset(padded + len_bytes, (uint8_t)pad_len, pad_len);

  ctx->blocks = padded_len_bytes / 16;

  ctx->data = (uint32_t *)malloc(ctx->blocks * 4 * sizeof(uint32_t));
  if (!ctx->data) {
    free(padded);
    return false;
  }

  for (size_t i = 0; i < ctx->blocks * 4; i++) {
    size_t byte_index = i * 4;
    ctx->data[i] = ((uint32_t)padded[byte_index] << 24) |
                   ((uint32_t)padded[byte_index + 1] << 16) |
                   ((uint32_t)padded[byte_index + 2] << 8) |
                   ((uint32_t)padded[byte_index + 3]);
  }

  free(padded);
  return true;
}

bool sm4_init_data(sm4_ctx *ctx, const uint8_t *data, size_t len_bytes,
                   bool raw) {
  if (!ctx || !data)
    return false;

  if (raw) {
    return add_data_raw(ctx, data, len_bytes);
  } else {
    return add_padding(ctx, data, len_bytes);
  }

  return true;
}

bool sm4_init_key(sm4_ctx *ctx, const uint8_t *key) {
  if (!ctx->context_initialized)
    return false;
  uint32_t mk[36];
  for (size_t i = 0; i < 4; i++) {
    size_t byte_offset = i * 4;
    mk[i] = ((uint32_t)key[byte_offset] << 24) |
            ((uint32_t)key[byte_offset + 1] << 16) |
            ((uint32_t)key[byte_offset + 2] << 8) |
            ((uint32_t)key[byte_offset + 3]);
    mk[i] ^= masked_fk_lookup(&ctx->fk, i);
  }

  for (size_t i = 0; i < 32; i++) {
    uint32_t tmp_xor =
        mk[i + 1] ^ mk[i + 2] ^ mk[i + 3] ^ masked_ck_lookup(&ctx->ck, i);
    uint32_t tmp = reverse_permutation(tmp_xor, &ctx->sbox);
    mk[i + 4] = mk[i] ^ tmp;
    ctx->round_keys[i] = mk[i + 4];
  }
  return true;
}

bool sm4_encrypt(sm4_ctx *ctx) {
  if (!ctx || !ctx->context_initialized || !ctx->data)
    return false;

  uint32_t *blocks = ctx->data;

  for (size_t block = 0; block < ctx->blocks; block++) {
    uint32_t x[36];
    uint32_t *current_block = &blocks[block * 4];

    x[0] = current_block[0];
    x[1] = current_block[1];
    x[2] = current_block[2];
    x[3] = current_block[3];

    for (int i = 0; i < 32; i++) {
      x[i + 4] = x[i] ^ permutation(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^
                                        ctx->round_keys[i],
                                    &ctx->sbox);
    }

    current_block[0] = x[35];
    current_block[1] = x[34];
    current_block[2] = x[33];
    current_block[3] = x[32];
  }

  return true;
}

bool sm4_decrypt(sm4_ctx *ctx) {
  if (!ctx || !ctx->context_initialized || !ctx->data)
    return false;

  uint32_t *blocks = ctx->data;

  for (size_t block = 0; block < ctx->blocks; block++) {
    uint32_t x[36];
    uint32_t *current_block = &blocks[block * 4];

    x[0] = current_block[0];
    x[1] = current_block[1];
    x[2] = current_block[2];
    x[3] = current_block[3];

    for (int i = 0; i < 32; i++) {
      x[i + 4] = x[i] ^ permutation(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^
                                        ctx->round_keys[31 - i],
                                    &ctx->sbox);
    }

    current_block[0] = x[35];
    current_block[1] = x[34];
    current_block[2] = x[33];
    current_block[3] = x[32];
  }

  return true;
}