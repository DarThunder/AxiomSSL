/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#include "sm4_ctx.h"
#include <string.h>

static void secure_memzero(void *ptr, size_t len) {
  volatile unsigned char *p = (volatile unsigned char *)ptr;
  while (len--) {
    *p++ = 0;
  }
}

inline bool is_rekey_needed(const sm4_ctx *ctx) {
  return ctx->bytes_processed >= ctx->rekey_threshold;
}

inline void increment_block_counter(sm4_ctx *ctx) {
  ctx->bytes_processed += SM4_BLOCK_SIZE;
}

inline bool init_masked_sbox(sbox_ctx *ms) {
  sbox_ctx tmp;
  memset(&tmp, 0, sizeof(tmp));
  uintptr_t valid = (uintptr_t)ms != 0;
  uintptr_t mask = -valid;
  sbox_ctx *safe = valid ? ms : &tmp;
  get_random_mask(&safe->mask);

  for (int i = 0; i < SM4_SBOX_SIZE; i++) {
    safe->s_masked[i] = SM4_SBOX[i] ^ safe->mask;
  }
  safe->initialized = (safe->initialized & ~mask) | (1 & mask);

  return valid;
}

inline uint8_t masked_sbox_lookup(const sbox_ctx *ms, uint8_t index) {
  uint8_t mask = ms ? ms->mask : 0;
  uint8_t is_valid = ms && ms->initialized;
  uint8_t masked_result = is_valid ? ms->s_masked[index] : 0;
  return masked_result ^ (mask & -is_valid);
}

inline bool rekey_masked_sbox(sbox_ctx *ms) { return init_masked_sbox(ms); }

inline bool init_sm4_masked_context(sm4_ctx *ctx) {
  sm4_ctx tmp;
  memset(&tmp, 0, sizeof(tmp));

  sm4_ctx *safe = ctx ? ctx : &tmp;

  int fail = ctx ? 0 : 1;
  fail |= !init_masked_sbox(&safe->sbox);
  fail |= !init_masked_ck(&safe->ck);
  fail |= !init_masked_fk(&safe->fk);

  safe->bytes_processed = 0;
  safe->rekey_threshold = SM4_REKEY_THRESHOLD;
  safe->context_initialized = !fail;

  memset(safe->round_keys, 0, sizeof(safe->round_keys));

  return (!fail) && (ctx != NULL);
}

inline void cleanup_sm4_masked_context(sm4_ctx *ctx) {
  if (!ctx || !ctx->fk.initialized || !ctx->ck.initialized ||
      !ctx->sbox.initialized)
    return;

  secure_memzero(ctx->fk.fk_masked, sizeof(ctx->fk.fk_masked));
  ctx->fk.mask = 0;
  ctx->fk.initialized = false;

  secure_memzero(ctx->ck.ck_masked, sizeof(ctx->ck.ck_masked));
  ctx->ck.mask = 0;
  ctx->ck.initialized = false;

  secure_memzero(ctx->sbox.s_masked, sizeof(ctx->sbox.s_masked));
  ctx->sbox.mask = 0;
  ctx->sbox.initialized = false;

  secure_memzero(ctx->round_keys, sizeof(ctx->round_keys));
  ctx->bytes_processed = 0;
  ctx->rekey_threshold = 0;
  ctx->context_initialized = false;

  if (ctx->data) {
    secure_memzero(ctx->data, ctx->blocks * sizeof(uint32_t));
    free(ctx->data);
    ctx->data = NULL;
  }
  ctx->blocks = 0;

  secure_memzero(ctx, sizeof(*ctx));
}

inline bool update_byte_counter(sm4_ctx *ctx, size_t bytes) {
  if (!ctx || !ctx->context_initialized)
    return false;

  ctx->bytes_processed += bytes;

  if (is_rekey_needed(ctx)) {
    if (!rekey_masked_sbox(&ctx->sbox)) {
      return false;
    }
    ctx->bytes_processed = 0;
  }

  return true;
}

inline bool init_masked_fk(fk_ctx *mfk) {
  fk_ctx tmp;
  memset(&tmp, 0, sizeof(tmp));
  fk_ctx *safe = mfk ? mfk : &tmp;
  int fail = mfk ? 0 : 1;
  fail |= ((uintptr_t)mfk == 0);
  get_random_mask32(&safe->mask);

  for (int i = 0; i < 4; i++) {
    safe->fk_masked[i] = SM4_FK[i] ^ safe->mask;
  }

  safe->initialized = !fail;
  return !fail;
}

inline uint32_t masked_fk_lookup(const fk_ctx *mfk, int index) {
  if (!mfk || !mfk->initialized || index < 0 || index >= 4) {
    return 0;
  }

  uint32_t masked_result = mfk->fk_masked[index];
  return masked_result ^ mfk->mask;
}

inline bool rekey_masked_fk(fk_ctx *mfk) { return init_masked_fk(mfk); }

inline bool init_masked_ck(ck_ctx *mck) {
  ck_ctx tmp;
  memset(&tmp, 0, sizeof(tmp));
  ck_ctx *safe = mck ? mck : &tmp;
  int fail = mck ? 0 : 1;
  fail |= ((uintptr_t)mck == 0);
  get_random_mask32(&safe->mask);

  for (int i = 0; i < 32; i++) {
    safe->ck_masked[i] = SM4_CK[i] ^ safe->mask;
  }

  safe->initialized = !fail;
  return !fail;
}

inline uint32_t masked_ck_lookup(const ck_ctx *mck, int index) {
  if (!mck || !mck->initialized || index < 0 || index >= 32) {
    return 0;
  }

  uint32_t masked_result = mck->ck_masked[index];
  return masked_result ^ mck->mask;
}

inline bool rekey_masked_ck(ck_ctx *mck) { return init_masked_ck(mck); }