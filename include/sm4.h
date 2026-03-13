/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#ifndef SM4_H
#define SM4_H

#include "sm4_ctx.h"

bool sm4_init_data(sm4_ctx *ctx, const uint8_t *data, size_t len_bytes,
                   bool raw);
bool sm4_init_key(sm4_ctx *ctx, const uint8_t *key);
bool sm4_encrypt(sm4_ctx *ctx);
bool sm4_decrypt(sm4_ctx *ctx);

#endif