/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#ifndef CHACHA20_H
#define CHACHA20_H

#include <stddef.h>
#include <stdint.h>

typedef struct __attribute__((aligned(64))) {
  uint32_t state[16];
  uint8_t *in;
  size_t len;
  uint8_t *out;
} chacha20_ctx;

void chacha20_init(chacha20_ctx *ctx, const uint8_t key[32], uint8_t *in,
                   size_t len, uint8_t *out);
void chacha20_update(chacha20_ctx *ctx);

#endif