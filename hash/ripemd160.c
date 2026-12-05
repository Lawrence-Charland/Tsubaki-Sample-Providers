/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: RIPEMD-160 (ISO/IEC 10118-3), 20-byte digest. */

#include "provider_abi.h"
#include "provider_common.h"

#include <stdint.h>
#include <string.h>

#define RIPEMD_BLOCK_LEN 64u
#define RIPEMD_DIGEST_LEN 20u

static const unsigned rl[80] = {
    0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15,
    7,  4,  13, 1,  10, 6,  15, 3,  12, 0,  9,  5,  2,  14, 11, 8,
    3,  10, 14, 4,  9,  15, 8,  1,  2,  7,  0,  6,  13, 11, 5,  12,
    1,  9,  11, 10, 0,  8,  12, 4,  13, 3,  7,  15, 14, 5,  6,  2,
    4,  0,  5,  9,  7,  12, 2,  10, 14, 1,  3,  8,  11, 6,  15, 13};

static const unsigned rr[80] = {
    5,  14, 7,  0,  9,  2,  11, 4,  13, 6,  15, 8,  1,  10, 3,  12,
    6,  11, 3,  7,  0,  13, 5,  10, 14, 15, 8,  12, 4,  9,  1,  2,
    15, 5,  1,  3,  7,  14, 6,  9,  11, 8,  12, 2,  10, 0,  4,  13,
    8,  6,  4,  1,  3,  11, 15, 0,  5,  12, 2,  13, 9,  7,  10, 14,
    12, 15, 10, 4,  1,  5,  8,  7,  6,  2,  13, 14, 0,  3,  9,  11};

static const unsigned sl[80] = {
    11, 14, 15, 12, 5,  8,  7,  9,  11, 13, 14, 15, 6,  7,  9,  8,
    7,  6,  8,  13, 11, 9,  7,  15, 7,  12, 15, 9,  11, 7,  13, 12,
    11, 13, 6,  7,  14, 9,  13, 15, 14, 8,  13, 6,  5,  12, 7,  5,
    11, 12, 14, 15, 14, 15, 9,  8,  9,  14, 5,  6,  8,  6,  5,  12,
    9,  15, 5,  11, 6,  8,  13, 12, 5,  12, 13, 14, 11, 8,  5,  6};

static const unsigned sr[80] = {
    8,  9,  9,  11, 13, 15, 15, 5,  7,  7,  8,  11, 14, 14, 12, 6,
    9,  13, 15, 7,  12, 8,  9,  11, 7,  7,  12, 7,  6,  15, 13, 11,
    9,  7,  15, 11, 8,  6,  6,  14, 12, 13, 5,  14, 13, 13, 7,  5,
    15, 5,  8,  11, 14, 14, 6,  14, 6,  9,  12, 9,  12, 5,  15, 8,
    8,  5,  12, 9,  12, 5,  14, 6,  8,  13, 6,  5,  15, 13, 11, 11};

/* The two lines use the same five constants in opposite order. */
static const uint32_t kl[5] = {0x00000000u, 0x5a827999u, 0x6ed9eba1u,
                               0x8f1bbcdcu, 0xa953fd4eu};
static const uint32_t kr[5] = {0x50a28be6u, 0x5c4dd124u, 0x6d703ef3u,
                               0x7a6d76e9u, 0x00000000u};

typedef struct ripemd_state
{
    uint32_t h[5];
    uint8_t buf[RIPEMD_BLOCK_LEN];
    size_t buf_len;
    uint64_t total;
} ripemd_state;

static uint32_t rol(uint32_t x, unsigned n)
{
    return (x << n) | (x >> (32u - n));
}

static uint32_t f(unsigned j, uint32_t x, uint32_t y, uint32_t z)
{
    switch (j / 16)
    {
    case 0:
        return x ^ y ^ z;
    case 1:
        return (x & y) | (~x & z);
    case 2:
        return (x | ~y) ^ z;
    case 3:
        return (x & z) | (y & ~z);
    default:
        return x ^ (y | ~z);
    }
}

static void compress(ripemd_state *s, const uint8_t *block)
{
    uint32_t x[16];
    uint32_t al, bl, cl, dl, el;
    uint32_t ar, br, cr, dr, er;
    uint32_t t;
    size_t i;
    unsigned j;

    for (i = 0; i < 16; ++i)
    {
        const size_t at = 4 * i;
        x[i] = (uint32_t)block[at] |
               (uint32_t)block[at + 1] << 8 |
               (uint32_t)block[at + 2] << 16 |
               (uint32_t)block[at + 3] << 24;
    }

    al = s->h[0];
    bl = s->h[1];
    cl = s->h[2];
    dl = s->h[3];
    el = s->h[4];
    ar = s->h[0];
    br = s->h[1];
    cr = s->h[2];
    dr = s->h[3];
    er = s->h[4];

    for (j = 0; j < 80; ++j)
    {
        t = rol(al + f(j, bl, cl, dl) + x[rl[j]] + kl[j / 16], sl[j]) + el;
        al = el;
        el = dl;
        dl = rol(cl, 10);
        cl = bl;
        bl = t;

        t = rol(ar + f(79 - j, br, cr, dr) + x[rr[j]] + kr[j / 16], sr[j]) + er;
        ar = er;
        er = dr;
        dr = rol(cr, 10);
        cr = br;
        br = t;
    }

    t = s->h[1] + cl + dr;
    s->h[1] = s->h[2] + dl + er;
    s->h[2] = s->h[3] + el + ar;
    s->h[3] = s->h[4] + al + br;
    s->h[4] = s->h[0] + bl + cr;
    s->h[0] = t;
}

static void ripemd_init(ripemd_state *s)
{
    static const uint32_t iv[5] = {0x67452301u, 0xefcdab89u, 0x98badcfeu,
                                   0x10325476u, 0xc3d2e1f0u};
    memcpy(s->h, iv, sizeof iv);
    s->buf_len = 0;
    s->total = 0;
}

static void ripemd_update(void *v, const uint8_t *input, size_t input_len)
{
    ripemd_state *s = (ripemd_state *)v;

    s->total += input_len;
    if (s->buf_len > 0)
    {
        const size_t space = RIPEMD_BLOCK_LEN - s->buf_len;
        const size_t take = input_len < space ? input_len : space;
        memcpy(s->buf + s->buf_len, input, take);
        s->buf_len += take;
        input += take;
        input_len -= take;
        if (s->buf_len == RIPEMD_BLOCK_LEN)
        {
            compress(s, s->buf);
            s->buf_len = 0;
        }
    }
    while (input_len >= RIPEMD_BLOCK_LEN)
    {
        compress(s, input);
        input += RIPEMD_BLOCK_LEN;
        input_len -= RIPEMD_BLOCK_LEN;
    }
    if (input_len > 0)
    {
        memcpy(s->buf, input, input_len);
        s->buf_len = input_len;
    }
}

static void ripemd_final(void *v, uint8_t *out, size_t *out_len)
{
    ripemd_state *s = (ripemd_state *)v;
    uint8_t tail[2 * RIPEMD_BLOCK_LEN];
    size_t tail_len;
    uint64_t bits;
    ripemd_state copy;
    size_t i;
    size_t b;

    memset(tail, 0, sizeof tail);
    memcpy(tail, s->buf, s->buf_len);
    tail[s->buf_len] = 0x80;
    tail_len = s->buf_len < RIPEMD_BLOCK_LEN - 8 ? RIPEMD_BLOCK_LEN
                                                 : 2 * RIPEMD_BLOCK_LEN;
    bits = s->total * 8;
    for (i = 0; i < 8; ++i)
        tail[tail_len - 8 + i] = (uint8_t)(bits >> (8 * i));

    copy = *s;
    compress(&copy, tail);
    if (tail_len == 2 * RIPEMD_BLOCK_LEN)
        compress(&copy, tail + RIPEMD_BLOCK_LEN);

    for (i = 0; i < 5; ++i)
        for (b = 0; b < 4; ++b)
            out[4 * i + b] = (uint8_t)(copy.h[i] >> (8 * b));
    *out_len = RIPEMD_DIGEST_LEN;
}

static const tsubaki_hash_ops ripemd_ops = {ripemd_update, ripemd_final};

const char *tsubaki_provider_name(void)
{
    return "ripemd160";
}

const char *tsubaki_algo_info(void)
{
    return "Digest:     20 bytes\n"
           "Key:        none\n"
           "Note:       RIPEMD-160 (ISO/IEC 10118-3). A 160-bit hash from the EU RIPE\n"
           "            project, still used by Bitcoin.\n"
           "            Part of tsubaki-providers:\n"
           "            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers.";
}

bool tsubaki_is_keyed(void)
{
    return false;
}

bool tsubaki_check_key(const char *key, size_t length)
{
    (void)key;
    (void)length;
    return true;
}

struct tsubaki_checksum_result tsubaki_checksum_file(const char *path,
                                                     const char *key,
                                                     size_t length)
{
    struct tsubaki_checksum_result result = {{0}, 0};
    ripemd_state state;

    (void)key;
    (void)length;
    ripemd_init(&state);
    result.errcode = tsubaki_hash_file(path, &state, &ripemd_ops,
                                       result.result, sizeof result.result);
    return result;
}
