/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#ifndef RNG_H
#define RNG_H
#include <stdalign.h>
#include <stdbool.h>
#include <stdint.h>
#include <wmmintrin.h>
#ifdef _WIN32
#include <bcrypt.h>
#include <windows.h>
#pragma comment(lib, "bcrypt.lib")
#else
#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>
#if defined(__OpenBSD__) || defined(__FreeBSD__) || defined(__NetBSD__) ||     \
    defined(__APPLE__)
#include <stdlib.h>
#define USE_ARC4RANDOM
#endif
#endif

bool get_random_aes_block(__m128i *out);
bool get_random_chacha20_block(uint8_t nonce[12]);
void get_random_mask(uint8_t *mask);
void get_random_mask32(uint32_t *mask);

#endif