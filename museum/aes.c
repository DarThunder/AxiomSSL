/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#define AES_ENCRYPT_ROUND_TRYHARD()                                            \
  do {                                                                         \
    b1 = _mm_aesenc_si128(b1, key0);                                           \
    b4 = _mm_aesenc_si128(b4, key1);                                           \
    b7 = _mm_aesenc_si128(b7, key2);                                           \
    b10 = _mm_aesenc_si128(b10, key3);                                         \
                                                                               \
    b2 = _mm_aesenc_si128(b2, key0);                                           \
    b5 = _mm_aesenc_si128(b5, key1);                                           \
    b8 = _mm_aesenc_si128(b8, key2);                                           \
    b11 = _mm_aesenc_si128(b11, key3);                                         \
                                                                               \
    b3 = _mm_aesenc_si128(b3, key0);                                           \
    b6 = _mm_aesenc_si128(b6, key1);                                           \
    b9 = _mm_aesenc_si128(b9, key2);                                           \
    b12 = _mm_aesenc_si128(b12, key3);                                         \
  } while (0)
#define AES_ENCRYPT_BLOCKS_TRYHARD(round_keys)                                 \
  do {                                                                         \
    register __m128i key0 asm("xmm0") = *(round_keys + 0);                     \
    register __m128i key1 asm("xmm1") = *(round_keys + 0);                     \
    register __m128i key2 asm("xmm2") = *(round_keys + 0);                     \
    register __m128i key3 asm("xmm3") = *(round_keys + 0);                     \
    register __m128i b1 asm("xmm4") = _mm_xor_si128(*(curr + 0), key0);        \
    register __m128i b4 asm("xmm5") = _mm_xor_si128(*(curr + 1), key1);        \
    register __m128i b7 asm("xmm6") = _mm_xor_si128(*(curr + 2), key2);        \
    register __m128i b10 asm("xmm7") = _mm_xor_si128(*(curr + 3), key3);       \
    register __m128i b2 asm("xmm8") = _mm_xor_si128(*(curr + 4), key0);        \
    register __m128i b5 asm("xmm9") = _mm_xor_si128(*(curr + 5), key1);        \
    register __m128i b8 asm("xmm10") = _mm_xor_si128(*(curr + 6), key2);       \
    register __m128i b11 asm("xmm11") = _mm_xor_si128(*(curr + 7), key3);      \
    register __m128i b3 asm("xmm12") = _mm_xor_si128(*(curr + 8), key0);       \
    register __m128i b6 asm("xmm13") = _mm_xor_si128(*(curr + 9), key1);       \
    register __m128i b9 asm("xmm14") = _mm_xor_si128(*(curr + 10), key2);      \
    register __m128i b12 asm("xmm15") = _mm_xor_si128(*(curr + 11), key3);     \
                                                                               \
    key0 = *(round_keys + 1);                                                  \
    key1 = *(round_keys + 1);                                                  \
    key2 = *(round_keys + 1);                                                  \
    key3 = *(round_keys + 1);                                                  \
    AES_ENCRYPT_ROUND_TRYHARD();                                               \
    key0 = *(round_keys + 2);                                                  \
    key1 = *(round_keys + 2);                                                  \
    key2 = *(round_keys + 2);                                                  \
    key3 = *(round_keys + 2);                                                  \
    AES_ENCRYPT_ROUND_TRYHARD();                                               \
    key0 = *(round_keys + 3);                                                  \
    key1 = *(round_keys + 3);                                                  \
    key2 = *(round_keys + 3);                                                  \
    key3 = *(round_keys + 3);                                                  \
    AES_ENCRYPT_ROUND_TRYHARD();                                               \
    key0 = *(round_keys + 4);                                                  \
    key1 = *(round_keys + 4);                                                  \
    key2 = *(round_keys + 4);                                                  \
    key3 = *(round_keys + 4);                                                  \
    AES_ENCRYPT_ROUND_TRYHARD();                                               \
    key0 = *(round_keys + 5);                                                  \
    key1 = *(round_keys + 5);                                                  \
    key2 = *(round_keys + 5);                                                  \
    key3 = *(round_keys + 5);                                                  \
    AES_ENCRYPT_ROUND_TRYHARD();                                               \
    key0 = *(round_keys + 6);                                                  \
    key1 = *(round_keys + 6);                                                  \
    key2 = *(round_keys + 6);                                                  \
    key3 = *(round_keys + 6);                                                  \
    AES_ENCRYPT_ROUND_TRYHARD();                                               \
    key0 = *(round_keys + 7);                                                  \
    key1 = *(round_keys + 7);                                                  \
    key2 = *(round_keys + 7);                                                  \
    key3 = *(round_keys + 7);                                                  \
    AES_ENCRYPT_ROUND_TRYHARD();                                               \
    key0 = *(round_keys + 8);                                                  \
    key1 = *(round_keys + 8);                                                  \
    key2 = *(round_keys + 8);                                                  \
    key3 = *(round_keys + 8);                                                  \
    AES_ENCRYPT_ROUND_TRYHARD();                                               \
    key0 = *(round_keys + 9);                                                  \
    key1 = *(round_keys + 9);                                                  \
    key2 = *(round_keys + 9);                                                  \
    key3 = *(round_keys + 9);                                                  \
    AES_ENCRYPT_ROUND_TRYHARD();                                               \
                                                                               \
    key0 = *(round_keys + 10);                                                 \
    key1 = *(round_keys + 10);                                                 \
    key2 = *(round_keys + 10);                                                 \
    key3 = *(round_keys + 10);                                                 \
    *(curr + 0) = _mm_aesenclast_si128(b1, key0);                              \
    *(curr + 1) = _mm_aesenclast_si128(b4, key1);                              \
    *(curr + 2) = _mm_aesenclast_si128(b7, key2);                              \
    *(curr + 3) = _mm_aesenclast_si128(b10, key3);                             \
    *(curr + 4) = _mm_aesenclast_si128(b2, key0);                              \
    *(curr + 5) = _mm_aesenclast_si128(b5, key1);                              \
    *(curr + 6) = _mm_aesenclast_si128(b8, key2);                              \
    *(curr + 7) = _mm_aesenclast_si128(b11, key3);                             \
    *(curr + 8) = _mm_aesenclast_si128(b3, key0);                              \
    *(curr + 9) = _mm_aesenclast_si128(b6, key1);                              \
    *(curr + 10) = _mm_aesenclast_si128(b9, key2);                             \
    *(curr + 11) = _mm_aesenclast_si128(b12, key3);                            \
    curr += 12;                                                                \
  } while (0);