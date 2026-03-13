/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#include "chacha20_ctx.h"
#include "rng.h"
#include <string.h>

void chacha20_init(chacha20_ctx *ctx, const uint8_t key[32], uint8_t *in,
                   size_t len, uint8_t *out) {
  ctx->state[0] = 0x61707865;
  ctx->state[1] = 0x3320646e;
  ctx->state[2] = 0x79622d32;
  ctx->state[3] = 0x6b206574;
  memcpy(&ctx->state[4], key, 32);
  ctx->state[12] = 0;
  chacha20_update(ctx);
  ctx->in = in;
  ctx->len = len;
  ctx->out = out;
}

void chacha20_update(chacha20_ctx *ctx) {
  uint8_t nonce[12];
  if (!get_random_chacha20_block(nonce))
    return;
  memcpy(&ctx->state[13], nonce, 12);
}