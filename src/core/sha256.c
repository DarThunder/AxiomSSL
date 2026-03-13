/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026-Present DarThunder
 */

#include "sha256.h"

static const char hex_digits[] = "0123456789abcdef";

static const uint32_t H[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                              0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define SHA256_EXPAND_W(j)                                                     \
  do {                                                                         \
    uint32_t s0 =                                                              \
        rotr(w[(j) - 15], 7) ^ rotr(w[(j) - 15], 18) ^ (w[(j) - 15] >> 3);     \
    uint32_t s1 =                                                              \
        rotr(w[(j) - 2], 17) ^ rotr(w[(j) - 2], 19) ^ (w[(j) - 2] >> 10);      \
    w[(j)] = w[(j) - 16] + s0 + w[(j) - 7] + s1;                               \
  } while (0)

#define sha256_rnds4()                                                         \
  do {                                                                         \
    uint32_t temp;                                                             \
    temp = h + step1(e, f, g) + K[i + j + 0] + w[j + 0];                       \
    h = temp + d;                                                              \
    d = temp + step2(a, b, c);                                                 \
    temp = g + step1(h, e, f) + K[i + j + 1] + w[j + 1];                       \
    g = temp + c;                                                              \
    c = temp + step2(d, a, b);                                                 \
    temp = f + step1(g, h, e) + K[i + j + 2] + w[j + 2];                       \
    f = temp + b;                                                              \
    b = temp + step2(c, d, a);                                                 \
    temp = e + step1(f, g, h) + K[i + j + 3] + w[j + 3];                       \
    e = temp + a;                                                              \
    a = temp + step2(b, c, d);                                                 \
    j += 4;                                                                    \
  } while (0);

#define BYTE_SHIFT(i)                                                          \
  do {                                                                         \
    *ptr++ = (ctx->state[i] >> 3 * 8) & 0xff;                                  \
    *ptr++ = (ctx->state[i] >> 2 * 8) & 0xff;                                  \
    *ptr++ = (ctx->state[i] >> 1 * 8) & 0xff;                                  \
    *ptr++ = (ctx->state[i] >> 0 * 8) & 0xff;                                  \
  } while (0);

#define NIBBLE_SHIFT(i)                                                        \
  do {                                                                         \
    *dst_hex65++ = hex_digits[(ctx->state[i] >> 28) & 0xf];                    \
    *dst_hex65++ = hex_digits[(ctx->state[i] >> 24) & 0xf];                    \
    *dst_hex65++ = hex_digits[(ctx->state[i] >> 20) & 0xf];                    \
    *dst_hex65++ = hex_digits[(ctx->state[i] >> 16) & 0xf];                    \
    *dst_hex65++ = hex_digits[(ctx->state[i] >> 12) & 0xf];                    \
    *dst_hex65++ = hex_digits[(ctx->state[i] >> 8) & 0xf];                     \
    *dst_hex65++ = hex_digits[(ctx->state[i] >> 4) & 0xf];                     \
    *dst_hex65++ = hex_digits[(ctx->state[i] >> 0) & 0xf];                     \
  } while (0)

static inline uint32_t rotr(uint32_t x, int n) {
  return (x >> n) | (x << (32 - n));
}

static inline uint32_t step1(uint32_t e, uint32_t f, uint32_t g) {
  return (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ ((~e) & g));
}

static inline uint32_t step2(uint32_t a, uint32_t b, uint32_t c) {
  return (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) +
         ((a & b) ^ (a & c) ^ (b & c));
}

void sha256_compress(sha256_ctx *ctx) {
  uint32_t w[64];
  uint32_t *state = ctx->state;
  const uint8_t *data = ctx->collector;

  w[0] = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
         ((uint32_t)data[2] << 8) | ((uint32_t)data[3]);
  w[1] = ((uint32_t)data[4] << 24) | ((uint32_t)data[5] << 16) |
         ((uint32_t)data[6] << 8) | ((uint32_t)data[7]);
  w[2] = ((uint32_t)data[8] << 24) | ((uint32_t)data[9] << 16) |
         ((uint32_t)data[10] << 8) | ((uint32_t)data[11]);
  w[3] = ((uint32_t)data[12] << 24) | ((uint32_t)data[13] << 16) |
         ((uint32_t)data[14] << 8) | ((uint32_t)data[15]);
  w[4] = ((uint32_t)data[16] << 24) | ((uint32_t)data[17] << 16) |
         ((uint32_t)data[18] << 8) | ((uint32_t)data[19]);
  w[5] = ((uint32_t)data[20] << 24) | ((uint32_t)data[21] << 16) |
         ((uint32_t)data[22] << 8) | ((uint32_t)data[23]);
  w[6] = ((uint32_t)data[24] << 24) | ((uint32_t)data[25] << 16) |
         ((uint32_t)data[26] << 8) | ((uint32_t)data[27]);
  w[7] = ((uint32_t)data[28] << 24) | ((uint32_t)data[29] << 16) |
         ((uint32_t)data[30] << 8) | ((uint32_t)data[31]);
  w[8] = ((uint32_t)data[32] << 24) | ((uint32_t)data[33] << 16) |
         ((uint32_t)data[34] << 8) | ((uint32_t)data[35]);
  w[9] = ((uint32_t)data[36] << 24) | ((uint32_t)data[37] << 16) |
         ((uint32_t)data[38] << 8) | ((uint32_t)data[39]);
  w[10] = ((uint32_t)data[40] << 24) | ((uint32_t)data[41] << 16) |
          ((uint32_t)data[42] << 8) | ((uint32_t)data[43]);
  w[11] = ((uint32_t)data[44] << 24) | ((uint32_t)data[45] << 16) |
          ((uint32_t)data[46] << 8) | ((uint32_t)data[47]);
  w[12] = ((uint32_t)data[48] << 24) | ((uint32_t)data[49] << 16) |
          ((uint32_t)data[50] << 8) | ((uint32_t)data[51]);
  w[13] = ((uint32_t)data[52] << 24) | ((uint32_t)data[53] << 16) |
          ((uint32_t)data[54] << 8) | ((uint32_t)data[55]);
  w[14] = ((uint32_t)data[56] << 24) | ((uint32_t)data[57] << 16) |
          ((uint32_t)data[58] << 8) | ((uint32_t)data[59]);
  w[15] = ((uint32_t)data[60] << 24) | ((uint32_t)data[61] << 16) |
          ((uint32_t)data[62] << 8) | ((uint32_t)data[63]);

  SHA256_EXPAND_W(16);
  SHA256_EXPAND_W(17);
  SHA256_EXPAND_W(18);
  SHA256_EXPAND_W(19);
  SHA256_EXPAND_W(20);
  SHA256_EXPAND_W(21);
  SHA256_EXPAND_W(22);
  SHA256_EXPAND_W(23);
  SHA256_EXPAND_W(24);
  SHA256_EXPAND_W(25);
  SHA256_EXPAND_W(26);
  SHA256_EXPAND_W(27);
  SHA256_EXPAND_W(28);
  SHA256_EXPAND_W(29);
  SHA256_EXPAND_W(30);
  SHA256_EXPAND_W(31);
  SHA256_EXPAND_W(32);
  SHA256_EXPAND_W(33);
  SHA256_EXPAND_W(34);
  SHA256_EXPAND_W(35);
  SHA256_EXPAND_W(36);
  SHA256_EXPAND_W(37);
  SHA256_EXPAND_W(38);
  SHA256_EXPAND_W(39);
  SHA256_EXPAND_W(40);
  SHA256_EXPAND_W(41);
  SHA256_EXPAND_W(42);
  SHA256_EXPAND_W(43);
  SHA256_EXPAND_W(44);
  SHA256_EXPAND_W(45);
  SHA256_EXPAND_W(46);
  SHA256_EXPAND_W(47);
  SHA256_EXPAND_W(48);
  SHA256_EXPAND_W(49);
  SHA256_EXPAND_W(50);
  SHA256_EXPAND_W(51);
  SHA256_EXPAND_W(52);
  SHA256_EXPAND_W(53);
  SHA256_EXPAND_W(54);
  SHA256_EXPAND_W(55);
  SHA256_EXPAND_W(56);
  SHA256_EXPAND_W(57);
  SHA256_EXPAND_W(58);
  SHA256_EXPAND_W(59);
  SHA256_EXPAND_W(60);
  SHA256_EXPAND_W(61);
  SHA256_EXPAND_W(62);
  SHA256_EXPAND_W(63);

  uint32_t a = state[0];
  uint32_t b = state[1];
  uint32_t c = state[2];
  uint32_t d = state[3];
  uint32_t e = state[4];
  uint32_t f = state[5];
  uint32_t g = state[6];
  uint32_t h = state[7];

  int i = 0, j = 0;
  sha256_rnds4();
  sha256_rnds4();
  sha256_rnds4();
  sha256_rnds4();
  sha256_rnds4();
  sha256_rnds4();
  sha256_rnds4();
  sha256_rnds4();
  sha256_rnds4();
  sha256_rnds4();
  sha256_rnds4();
  sha256_rnds4();
  sha256_rnds4();
  sha256_rnds4();
  sha256_rnds4();
  sha256_rnds4();

  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
  state[5] += f;
  state[6] += g;
  state[7] += h;
}

void sha256_append_byte(sha256_ctx *ctx, uint8_t byte) {
  ctx->collector[ctx->khr_step++] = byte;
  ctx->bits += 8;

  if (ctx->khr_step == 64) {
    ctx->khr_step = 0;
    sha256_compress(ctx);
  }
}

void sha256_append(sha256_ctx *ctx, const void *src, size_t n_bytes) {
  const uint8_t *bytes = (const uint8_t *)src;
  size_t i;

  for (i = 0; i < n_bytes; i++) {
    sha256_append_byte(ctx, bytes[i]);
  }
}

void sha256_finalize(sha256_ctx *ctx) {
  int i;
  uint64_t bits = ctx->bits;

  sha256_append_byte(ctx, 0x80);

  while (ctx->khr_step != 56) {
    sha256_append_byte(ctx, 0);
  }

  sha256_append_byte(ctx, (bits >> 8 * 7) & 0xff);
  sha256_append_byte(ctx, (bits >> 8 * 6) & 0xff);
  sha256_append_byte(ctx, (bits >> 8 * 5) & 0xff);
  sha256_append_byte(ctx, (bits >> 8 * 4) & 0xff);
  sha256_append_byte(ctx, (bits >> 8 * 3) & 0xff);
  sha256_append_byte(ctx, (bits >> 8 * 2) & 0xff);
  sha256_append_byte(ctx, (bits >> 8 * 1) & 0xff);
  sha256_append_byte(ctx, (bits >> 8 * 0) & 0xff);
}

void sha256_finalize_hex(sha256_ctx *ctx, char *dst_hex65) {
  int i, j;
  uint8_t nibble;
  sha256_finalize(ctx);

  NIBBLE_SHIFT(0);
  NIBBLE_SHIFT(1);
  NIBBLE_SHIFT(2);
  NIBBLE_SHIFT(3);
  NIBBLE_SHIFT(4);
  NIBBLE_SHIFT(5);
  NIBBLE_SHIFT(6);
  NIBBLE_SHIFT(7);

  *dst_hex65 = '\0';
}

void sha256_finalize_bytes(sha256_ctx *ctx, void *dst_bytes32) {
  uint8_t *ptr = (uint8_t *)dst_bytes32;
  int i, j;
  sha256_finalize(ctx);

  BYTE_SHIFT(0);
  BYTE_SHIFT(1);
  BYTE_SHIFT(2);
  BYTE_SHIFT(3);
  BYTE_SHIFT(4);
  BYTE_SHIFT(5);
  BYTE_SHIFT(6);
  BYTE_SHIFT(7);
}

void sha256_hash(const void *src, size_t n_bytes, char *dst_hex65) {
  sha256_ctx ctx;

  sha256_init(&ctx);
  sha256_append(&ctx, src, n_bytes);
  sha256_finalize_hex(&ctx, dst_hex65);
}

void sha256_bytes(const void *src, size_t n_bytes, void *dst_bytes32) {
  sha256_ctx ctx;

  sha256_init(&ctx);
  sha256_append(&ctx, src, n_bytes);
  sha256_finalize_bytes(&ctx, dst_bytes32);
}