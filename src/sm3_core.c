/* SPDX-License-Identifier: GPL-2.0-only */

#include "sm3_core.h"

#include <string.h>

static uint32_t rotl(uint32_t x, unsigned n)
{
    n &= 31u;
    return n == 0 ? x : (x << n) | (x >> (32u - n));
}

static uint32_t p0(uint32_t x)
{
    return x ^ rotl(x, 9) ^ rotl(x, 17);
}

static uint32_t p1(uint32_t x)
{
    return x ^ rotl(x, 15) ^ rotl(x, 23);
}

static void compress(sm3_state *s, const uint8_t *block)
{
    uint32_t w[68];
    uint32_t w1[64];
    uint32_t a, b, c, d, e, f, g, h;
    size_t i;
    unsigned j;

    for (i = 0; i < 16; ++i)
        w[i] = (uint32_t)block[4 * i] << 24 |
               (uint32_t)block[4 * i + 1] << 16 |
               (uint32_t)block[4 * i + 2] << 8 |
               (uint32_t)block[4 * i + 3];
    for (i = 16; i < 68; ++i)
        w[i] = p1(w[i - 16] ^ w[i - 9] ^ rotl(w[i - 3], 15)) ^
               rotl(w[i - 13], 7) ^ w[i - 6];
    for (i = 0; i < 64; ++i)
        w1[i] = w[i] ^ w[i + 4];

    a = s->state[0];
    b = s->state[1];
    c = s->state[2];
    d = s->state[3];
    e = s->state[4];
    f = s->state[5];
    g = s->state[6];
    h = s->state[7];

    for (j = 0; j < 64; ++j)
    {
        const uint32_t tj = j < 16 ? 0x79cc4519u : 0x7a879d8au;
        const uint32_t ss1 = rotl(rotl(a, 12) + e + rotl(tj, j), 7);
        const uint32_t ss2 = ss1 ^ rotl(a, 12);
        const uint32_t ff =
            j < 16 ? (a ^ b ^ c) : ((a & b) | (a & c) | (b & c));
        const uint32_t gg = j < 16 ? (e ^ f ^ g) : ((e & f) | (~e & g));
        const uint32_t tt1 = ff + d + ss2 + w1[j];
        const uint32_t tt2 = gg + h + ss1 + w[j];
        d = c;
        c = rotl(b, 9);
        b = a;
        a = tt1;
        h = g;
        g = rotl(f, 19);
        f = e;
        e = p0(tt2);
    }

    s->state[0] ^= a;
    s->state[1] ^= b;
    s->state[2] ^= c;
    s->state[3] ^= d;
    s->state[4] ^= e;
    s->state[5] ^= f;
    s->state[6] ^= g;
    s->state[7] ^= h;
}

void sm3_init(sm3_state *s)
{
    static const uint32_t iv[8] = {0x7380166fu, 0x4914b2b9u, 0x172442d7u,
                                   0xda8a0600u, 0xa96f30bcu, 0x163138aau,
                                   0xe38dee4du, 0xb0fb0e4eu};
    memcpy(s->state, iv, sizeof iv);
    s->buf_len = 0;
    s->total_len = 0;
}

void sm3_update(sm3_state *s, const uint8_t *input, size_t input_len)
{
    if (input_len == 0)
        return;
    s->total_len += input_len;

    if (s->buf_len > 0)
    {
        const size_t space = SM3_BLOCK_LEN - s->buf_len;
        const size_t take = input_len < space ? input_len : space;
        memcpy(s->buf + s->buf_len, input, take);
        s->buf_len += take;
        input += take;
        input_len -= take;
        if (s->buf_len == SM3_BLOCK_LEN)
        {
            compress(s, s->buf);
            s->buf_len = 0;
        }
    }
    while (input_len >= SM3_BLOCK_LEN)
    {
        compress(s, input);
        input += SM3_BLOCK_LEN;
        input_len -= SM3_BLOCK_LEN;
    }
    if (input_len > 0)
    {
        memcpy(s->buf, input, input_len);
        s->buf_len = input_len;
    }
}

void sm3_final(const sm3_state *s, uint8_t out[SM3_DIGEST_LEN])
{
    uint8_t tail[2 * SM3_BLOCK_LEN];
    size_t tail_len;
    uint64_t bit_len;
    sm3_state copy;
    size_t i;
    size_t b;

    memset(tail, 0, sizeof tail);
    memcpy(tail, s->buf, s->buf_len);
    tail[s->buf_len] = 0x80;
    tail_len = s->buf_len < SM3_BLOCK_LEN - 8 ? SM3_BLOCK_LEN
                                              : 2 * SM3_BLOCK_LEN;
    bit_len = s->total_len * 8;
    for (i = 0; i < 8; ++i)
        tail[tail_len - 1 - i] = (uint8_t)(bit_len >> (8 * i));

    copy = *s;
    compress(&copy, tail);
    if (tail_len == 2 * SM3_BLOCK_LEN)
        compress(&copy, tail + SM3_BLOCK_LEN);

    for (i = 0; i < 8; ++i)
        for (b = 0; b < 4; ++b)
            out[4 * i + b] = (uint8_t)(copy.state[i] >> (24 - 8 * b));
}

