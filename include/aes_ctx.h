/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#ifndef AES_CTX_H
#define AES_CTX_H

#include <immintrin.h>
#include <stdbool.h>

typedef struct __attribute__((aligned(64))) {
  __m128i *data;
  __m128i *round_keys;
  size_t blocks __attribute__((aligned(64)));
  size_t original_len __attribute__((aligned(64)));
  void *extra __attribute__((aligned(64)));
} aes_ctx;

typedef struct __attribute__((aligned(64))) {
  __m128i iv;
} nonce_dlc;

typedef struct __attribute__((aligned(64))) {
  __m128i *blocks;
  void *extra __attribute__((aligned(64)));
} nonces_dlc;

typedef struct __attribute__((aligned(64))) {
  __m128i h;
} gcm_dlc;

bool init(aes_ctx *mat, size_t capacity);
bool push(__m128i *mat, const void *data);
bool push_bytes(__m128i *mat, const __m128i *data);
void release(aes_ctx *mat);
void nonces_dlc_release(nonces_dlc *nonces_ctx);
void gcm_dlc_release(gcm_dlc *gcm_ctx);

#endif