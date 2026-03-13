/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#include "rng.h"
#include <string.h>

static void secure_zero(void *s, size_t n) {
  volatile uint8_t *p = (volatile uint8_t *)s;
  while (n--)
    *p++ = 0;
}

static inline bool get_random_bytes(uint8_t *buffer, size_t length) {
#ifdef _WIN32
  return BCRYPT_SUCCESS(BCryptGenRandom(NULL, buffer, (ULONG)length,
                                        BCRYPT_USE_SYSTEM_PREFERRED_RNG));
#else
#if defined(__linux__)
  return getrandom(buffer, length, 0) == (ssize_t)length;
#elif defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) ||   \
    defined(__APPLE__)
  arc4random_buf(buffer, length);
  return true;
#else
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd < 0)
    return false;

  bool success = read(fd, buffer, length) == (ssize_t)length;
  close(fd);
  return success;
#endif
#endif
}

bool get_random_aes_block(__m128i *out) {
  alignas(16) uint8_t buffer[16];
  bool success = get_random_bytes(buffer, 16);

  if (success) {
    *out = _mm_load_si128((const __m128i *)buffer);
  } else {
    *out = _mm_setzero_si128();
  }

  secure_zero(buffer, sizeof(buffer));
  return success;
}

bool get_random_chacha20_block(uint8_t nonce[12]) {
  return get_random_bytes(nonce, 12);
}

void get_random_mask(uint8_t *mask) {
  if (!get_random_bytes(mask, 1)) {
    *mask = 0x5A;
  }
}

void get_random_mask32(uint32_t *mask) {
  if (!get_random_bytes((uint8_t *)mask, 4)) {
    *mask = 0x5A5A5A5A;
  }
}