/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#ifndef SHA256_CTX_H
#define SHA256_CTX_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  uint32_t state[8];
  uint8_t collector[64];
  uint64_t bits;
  uint8_t khr_step;
} sha256_ctx;

void sha256_init(sha256_ctx *ctx);
void sha256_append_byte(sha256_ctx *ctx, uint8_t byte);
void sha256_append(sha256_ctx *ctx, const void *src, size_t n_bytes);
void sha256_finalize(sha256_ctx *ctx);
void sha256_finalize_hex(sha256_ctx *ctx, char *dst_hex65);
void sha256_finalize_bytes(sha256_ctx *ctx, void *dst_bytes32);

#endif