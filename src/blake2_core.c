/* SPDX-License-Identifier: GPL-2.0-only */

#include "blake2_core.h"

#include <string.h>

static const uint64_t iv64[8] = {
    0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull,
    0xa54ff53a5f1d36f1ull, 0x510e527fade682d1ull, 0x9b05688c2b3e6c1full,
    0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull};

static const uint32_t iv32[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};

static const uint8_t sigma[10][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}};

static uint64_t ror64(uint64_t x, unsigned n)
{
    return (x >> n) | (x << (64u - n));
}

static uint32_t ror32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

static uint64_t read64(const uint8_t *p)
{
    uint64_t v = 0;
    size_t i;
    for (i = 0; i < 8; ++i)
        v |= (uint64_t)p[i] << (8 * i);
    return v;
}

static uint32_t read32(const uint8_t *p)
{
    uint32_t v = 0;
    size_t i;
    for (i = 0; i < 4; ++i)
        v |= (uint32_t)p[i] << (8 * i);
    return v;
}

static void mix64(uint64_t v[16], unsigned a, unsigned b, unsigned c,
                  unsigned d, uint64_t x, uint64_t y)
{
    v[a] = v[a] + v[b] + x;
    v[d] = ror64(v[d] ^ v[a], 32);
    v[c] = v[c] + v[d];
    v[b] = ror64(v[b] ^ v[c], 24);
    v[a] = v[a] + v[b] + y;
    v[d] = ror64(v[d] ^ v[a], 16);
    v[c] = v[c] + v[d];
    v[b] = ror64(v[b] ^ v[c], 63);
}

static void mix32(uint32_t v[16], unsigned a, unsigned b, unsigned c,
                  unsigned d, uint32_t x, uint32_t y)
{
    v[a] = v[a] + v[b] + x;
    v[d] = ror32(v[d] ^ v[a], 16);
    v[c] = v[c] + v[d];
    v[b] = ror32(v[b] ^ v[c], 12);
    v[a] = v[a] + v[b] + y;
    v[d] = ror32(v[d] ^ v[a], 8);
    v[c] = v[c] + v[d];
    v[b] = ror32(v[b] ^ v[c], 7);
}

static void compress64(blake2_state *s, int last)
{
    uint64_t m[16];
    uint64_t v[16];
    size_t i;
    unsigned round;

    for (i = 0; i < 16; ++i)
        m[i] = read64(s->buffer + i * 8);
    for (i = 0; i < 8; ++i)
    {
        v[i] = s->h64[i];
        v[8 + i] = iv64[i];
    }
    v[12] ^= s->t_low;
    v[13] ^= s->t_high;
    if (last)
        v[14] = ~v[14];

    for (round = 0; round < 12; ++round)
    {
        const uint8_t *r = sigma[round % 10];
        mix64(v, 0, 4, 8, 12, m[r[0]], m[r[1]]);
        mix64(v, 1, 5, 9, 13, m[r[2]], m[r[3]]);
        mix64(v, 2, 6, 10, 14, m[r[4]], m[r[5]]);
        mix64(v, 3, 7, 11, 15, m[r[6]], m[r[7]]);
        mix64(v, 0, 5, 10, 15, m[r[8]], m[r[9]]);
        mix64(v, 1, 6, 11, 12, m[r[10]], m[r[11]]);
        mix64(v, 2, 7, 8, 13, m[r[12]], m[r[13]]);
        mix64(v, 3, 4, 9, 14, m[r[14]], m[r[15]]);
    }
    for (i = 0; i < 8; ++i)
        s->h64[i] ^= v[i] ^ v[8 + i];
}

static void compress32(blake2_state *s, int last)
{
    uint32_t m[16];
    uint32_t v[16];
    size_t i;
    unsigned round;

    for (i = 0; i < 16; ++i)
        m[i] = read32(s->buffer + i * 4);
    for (i = 0; i < 8; ++i)
    {
        v[i] = s->h32[i];
        v[8 + i] = iv32[i];
    }
    v[12] ^= (uint32_t)s->t_low;
    v[13] ^= (uint32_t)s->t_high;
    if (last)
        v[14] = ~v[14];

    for (round = 0; round < 10; ++round)
    {
        const uint8_t *r = sigma[round % 10];
        mix32(v, 0, 4, 8, 12, m[r[0]], m[r[1]]);
        mix32(v, 1, 5, 9, 13, m[r[2]], m[r[3]]);
        mix32(v, 2, 6, 10, 14, m[r[4]], m[r[5]]);
        mix32(v, 3, 7, 11, 15, m[r[6]], m[r[7]]);
        mix32(v, 0, 5, 10, 15, m[r[8]], m[r[9]]);
        mix32(v, 1, 6, 11, 12, m[r[10]], m[r[11]]);
        mix32(v, 2, 7, 8, 13, m[r[12]], m[r[13]]);
        mix32(v, 3, 4, 9, 14, m[r[14]], m[r[15]]);
    }
    for (i = 0; i < 8; ++i)
        s->h32[i] ^= v[i] ^ v[8 + i];
}

static void compress(blake2_state *s, int last)
{
    if (s->is64)
        compress64(s, last);
    else
        compress32(s, last);
}

static void add_counter(blake2_state *s, size_t bytes)
{
    const uint64_t before = s->t_low;
    s->t_low += bytes;
    if (s->t_low < before)
        ++s->t_high;
}

size_t blake2_block_bytes(int is64)
{
    return is64 ? 128u : 64u;
}

size_t blake2_max_out(int is64)
{
    return is64 ? 64u : 32u;
}

void blake2_init(blake2_state *s, int is64, size_t out_len,
                 const uint8_t salt[16], const uint8_t personal[16],
                 const uint8_t *key, size_t key_len)
{
    const size_t max_out = blake2_max_out(is64);
    size_t key_bytes = key_len > max_out ? max_out : key_len;
    size_t i;

    memset(s, 0, sizeof *s);
    s->is64 = is64;
    s->out_len = out_len > max_out ? max_out : out_len;

    /* RFC 7693 2.5: digest length, key length, fanout and depth all live in
     * the first word of the parameter block. */
    if (is64)
    {
        memset(s->h64, 0, sizeof s->h64);
        for (i = 0; i < 8; ++i)
            s->h64[i] = iv64[i];
        s->h64[0] ^= 0x01010000ull ^ ((uint64_t)key_bytes << 8) ^
                     (uint64_t)s->out_len;
        for (i = 0; i < 2; ++i)
        {
            s->h64[4 + i] ^= read64(salt + i * 8);
            s->h64[6 + i] ^= read64(personal + i * 8);
        }
    }
    else
    {
        memset(s->h32, 0, sizeof s->h32);
        for (i = 0; i < 8; ++i)
            s->h32[i] = iv32[i];
        s->h32[0] ^= 0x01010000u ^ ((uint32_t)key_bytes << 8) ^
                     (uint32_t)s->out_len;
        for (i = 0; i < 2; ++i)
        {
            s->h32[4 + i] ^= read32(salt + i * 4);
            s->h32[6 + i] ^= read32(personal + i * 4);
        }
    }

    if (key_bytes != 0)
    {
        /* The key is zero-padded to a full block and hashed ahead of the
         * message. */
        uint8_t block[BLAKE2_MAX_BLOCK];
        const size_t block_bytes = blake2_block_bytes(is64);
        memset(block, 0, sizeof block);
        memcpy(block, key, key_bytes);
        blake2_update(s, block, block_bytes);
    }
}

void blake2_update(blake2_state *s, const uint8_t *input, size_t input_len)
{
    const size_t block_bytes = blake2_block_bytes(s->is64);

    if (input_len == 0)
        return;

    while (input_len > 0)
    {
        size_t space;
        size_t take;
        if (s->buffer_len == block_bytes)
        {
            add_counter(s, s->buffer_len);
            compress(s, 0);
            s->buffer_len = 0;
        }
        space = block_bytes - s->buffer_len;
        take = input_len < space ? input_len : space;
        memcpy(s->buffer + s->buffer_len, input, take);
        s->buffer_len += take;
        input += take;
        input_len -= take;
    }
}

void blake2_final(const blake2_state *s, uint8_t *out)
{
    blake2_state copy = *s;
    const size_t block_bytes = blake2_block_bytes(s->is64);
    const size_t word = s->is64 ? 8u : 4u;
    size_t i;

    add_counter(&copy, copy.buffer_len);
    memset(copy.buffer + copy.buffer_len, 0, block_bytes - copy.buffer_len);
    compress(&copy, 1);

    for (i = 0; i < copy.out_len; ++i)
    {
        if (copy.is64)
            out[i] = (uint8_t)(copy.h64[i / word] >> (8 * (i % word)));
        else
            out[i] = (uint8_t)(copy.h32[i / word] >> (8 * (i % word)));
    }
}
