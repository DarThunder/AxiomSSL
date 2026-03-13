/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#ifndef SHA256_H
#define SHA256_H

#include "sha256_ctx.h"

#define SHA256_HEX_SIZE (64 + 1)

void sha256_hash(const void *src, size_t n_bytes, char *dst_hex65);
void sha256_bytes(const void *src, size_t n_bytes, void *dst_bytes32);

#endif