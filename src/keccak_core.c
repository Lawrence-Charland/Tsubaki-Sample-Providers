/* SPDX-License-Identifier: GPL-2.0-only */

#include "keccak_core.h"

#include <string.h>

static uint64_t rotl(uint64_t x, unsigned n)
{
    return n == 0 ? x : (x << n) | (x >> (64u - n));
}

/* rounds is 24 for Keccak-f[1600] proper, or 12 for Keccak-p[1600,12], which
 * FIPS 202 defines as the last 12 rounds of the full permutation. */
static void f1600(uint64_t a[25], unsigned rounds)
{
    static const uint64_t round_constant[24] = {
        0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808aull,
        0x8000000080008000ull, 0x000000000000808bull, 0x0000000080000001ull,
        0x8000000080008081ull, 0x8000000000008009ull, 0x000000000000008aull,
        0x0000000000000088ull, 0x0000000080008009ull, 0x000000008000000aull,
        0x000000008000808bull, 0x800000000000008bull, 0x8000000000008089ull,
        0x8000000000008003ull, 0x8000000000008002ull, 0x8000000000000080ull,
        0x000000000000800aull, 0x800000008000000aull, 0x8000000080008081ull,
        0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull};
    /* Rotation offsets, indexed x + 5y. */
    static const unsigned rho[25] = {0,  1,  62, 28, 27, 36, 44, 6,  55,
                                     20, 3,  10, 43, 25, 39, 41, 45, 15,
                                     21, 8,  18, 2,  61, 56, 14};
    unsigned round;

    for (round = 0; round < rounds; ++round)
    {
        uint64_t c[5];
        uint64_t b[25];
        size_t x;
        size_t y;

        for (x = 0; x < 5; ++x)
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        for (x = 0; x < 5; ++x)
        {
            const uint64_t d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
            for (y = 0; y < 5; ++y)
                a[x + 5 * y] ^= d;
        }

        for (y = 0; y < 5; ++y)
            for (x = 0; x < 5; ++x)
                b[y + 5 * ((2 * x + 3 * y) % 5)] =
                    rotl(a[x + 5 * y], rho[x + 5 * y]);

        for (y = 0; y < 5; ++y)
            for (x = 0; x < 5; ++x)
                a[x + 5 * y] = b[x + 5 * y] ^
                               (~b[(x + 1) % 5 + 5 * y] &
                                b[(x + 2) % 5 + 5 * y]);

        a[0] ^= round_constant[round + (24 - rounds)];
    }
}

static void absorb(keccak_sponge *s, const uint8_t *block)
{
    size_t lane;
    for (lane = 0; lane < s->rate / 8; ++lane)
    {
        uint64_t value = 0;
        size_t i;
        for (i = 0; i < 8; ++i)
            value |= (uint64_t)block[8 * lane + i] << (8 * i);
        s->state[lane] ^= value;
    }
    f1600(s->state, s->rounds);
}

/* Absorbs the padding without producing anything, so the state is ready for
 * one or more squeeze blocks. */
static void absorb_padding(keccak_sponge *s)
{
    size_t i;
    s->buf[s->buf_len] = s->domain;
    for (i = s->buf_len + 1; i < s->rate; ++i)
        s->buf[i] = 0;
    s->buf[s->rate - 1] ^= 0x80;
    absorb(s, s->buf);
    s->buf_len = 0;
}

void keccak_init(keccak_sponge *s, size_t rate, uint8_t domain,
                 unsigned rounds)
{
    memset(s, 0, sizeof *s);
    s->rate = rate;
    s->domain = domain;
    s->rounds = rounds;
}

void keccak_update(keccak_sponge *s, const uint8_t *input, size_t input_len)
{
    if (input_len == 0)
        return;

    if (s->buf_len > 0)
    {
        const size_t space = s->rate - s->buf_len;
        const size_t take = input_len < space ? input_len : space;
        memcpy(s->buf + s->buf_len, input, take);
        s->buf_len += take;
        input += take;
        input_len -= take;
        if (s->buf_len == s->rate)
        {
            absorb(s, s->buf);
            s->buf_len = 0;
        }
    }
    while (input_len >= s->rate)
    {
        absorb(s, input);
        input += s->rate;
        input_len -= s->rate;
    }
    if (input_len > 0)
    {
        memcpy(s->buf, input, input_len);
        s->buf_len = input_len;
    }
}

void keccak_final(const keccak_sponge *s, uint8_t *out, size_t out_len)
{
    keccak_sponge copy = *s;
    size_t done = 0;

    absorb_padding(&copy);
    while (done < out_len)
    {
        const size_t take =
            out_len - done < copy.rate ? out_len - done : copy.rate;
        size_t i;
        if (done != 0)
            f1600(copy.state, copy.rounds);
        for (i = 0; i < take; ++i)
            out[done + i] =
                (uint8_t)(copy.state[i / 8] >> (8 * (i % 8)));
        done += take;
    }
}
