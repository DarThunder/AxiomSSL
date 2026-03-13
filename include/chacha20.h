/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#ifndef CHACHA20
#define CHACHA20

#include "chacha20_ctx.h"

#define CHACHA20_SUCCESS 0
#define CHACHA20_INVALID_ARGUMENT 1

uint8_t chacha20_encrypt(chacha20_ctx *ctx);
uint8_t chacha20_decrypt(chacha20_ctx *ctx);

#endif