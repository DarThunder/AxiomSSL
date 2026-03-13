/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#include "aes_ctx.h"

bool init(aes_ctx *ctx, size_t initCapacity) {
  if (ctx->data)
    _mm_free(ctx->data);
  if (ctx->round_keys)
    _mm_free(ctx->round_keys);

  ctx->blocks = 0;
  ctx->data = (__m128i *)_mm_malloc((initCapacity + 1) * sizeof(__m128i), 64);
  ctx->round_keys = (__m128i *)_mm_malloc(11 * sizeof(__m128i), 64);
  ctx->original_len = 0;
  return 1;
}

bool push(__m128i *ctx, const void *data) {
  if (!ctx || !data) {
    return false;
  }
  _mm_store_si128(ctx, _mm_loadu_si128((const __m128i *)data));
  return true;
}

bool push_bytes(__m128i *ctx, const __m128i *data) {
  if (!ctx || !data) {
    return false;
  }
  _mm_store_si128(ctx, *data);
  return true;
}

void nonces_dlc_release(nonces_dlc *nonces_ctx) {
  if (!nonces_ctx)
    return;

  if (nonces_ctx->blocks) {
    _mm_free(nonces_ctx->blocks);
    nonces_ctx->blocks = NULL;
  }

  if (nonces_ctx->extra) {
    _mm_free(nonces_ctx->extra);
    nonces_ctx->extra = NULL;
  }

  _mm_free(nonces_ctx);
}

void gcm_dlc_release(gcm_dlc *gcm_ctx) {
  if (!gcm_ctx)
    return;

  _mm_free(gcm_ctx);
}

void release(aes_ctx *ctx) {
  if (!ctx)
    return;

  ctx->blocks = 0;
  ctx->original_len = 0;

  if (ctx->data) {
    _mm_free(ctx->data);
    ctx->data = NULL;
  }

  if (ctx->round_keys) {
    _mm_free(ctx->round_keys);
    ctx->round_keys = NULL;
  }
}