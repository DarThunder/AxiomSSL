/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#ifndef AES_H
#define AES_H

#include "aes_ctx.h"
#include <stdint.h>

uint8_t *ctx_extract_plaintext(const aes_ctx *ctx);
void aes_generate_iv(aes_ctx *ctx);
void aes_generate_nonces(aes_ctx *ctx);
void aes_generate_gcm_nonces(aes_ctx *ctx);
void aes_add_padding(aes_ctx *ctx, const uint8_t *input,
                     const size_t input_len);
void aes_key_expansion(aes_ctx *ctx, const uint8_t *key);
void aes_encrypt_block(__m128i *block, __m128i *round_keys);
void aes_decrypt_block(__m128i *block, __m128i *round_keys);
bool aes_cbc_encrypt(aes_ctx *ctx);
bool aes_cbc_decrypt(aes_ctx *ctx);
bool aes_ecb_encrypt(aes_ctx *ctx);
bool aes_ecb_decrypt(aes_ctx *ctx);
bool aes_ctr_encrypt(aes_ctx *ctx);
bool aes_ctr_decrypt(aes_ctx *ctx);
bool aes_gcm_encrypt(aes_ctx *ctx);
bool aes_gcm_decrypt(aes_ctx *ctx);
#endif