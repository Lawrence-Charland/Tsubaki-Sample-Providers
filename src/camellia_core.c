/* SPDX-License-Identifier: GPL-2.0-only */

#include "camellia_core.h"

static const uint8_t sbox1[256] = {
    0x70, 0x82, 0x2c, 0xec, 0xb3, 0x27, 0xc0, 0xe5, 0xe4, 0x85, 0x57, 0x35,
    0xea, 0x0c, 0xae, 0x41, 0x23, 0xef, 0x6b, 0x93, 0x45, 0x19, 0xa5, 0x21,
    0xed, 0x0e, 0x4f, 0x4e, 0x1d, 0x65, 0x92, 0xbd, 0x86, 0xb8, 0xaf, 0x8f,
    0x7c, 0xeb, 0x1f, 0xce, 0x3e, 0x30, 0xdc, 0x5f, 0x5e, 0xc5, 0x0b, 0x1a,
    0xa6, 0xe1, 0x39, 0xca, 0xd5, 0x47, 0x5d, 0x3d, 0xd9, 0x01, 0x5a, 0xd6,
    0x51, 0x56, 0x6c, 0x4d, 0x8b, 0x0d, 0x9a, 0x66, 0xfb, 0xcc, 0xb0, 0x2d,
    0x74, 0x12, 0x2b, 0x20, 0xf0, 0xb1, 0x84, 0x99, 0xdf, 0x4c, 0xcb, 0xc2,
    0x34, 0x7e, 0x76, 0x05, 0x6d, 0xb7, 0xa9, 0x31, 0xd1, 0x17, 0x04, 0xd7,
    0x14, 0x58, 0x3a, 0x61, 0xde, 0x1b, 0x11, 0x1c, 0x32, 0x0f, 0x9c, 0x16,
    0x53, 0x18, 0xf2, 0x22, 0xfe, 0x44, 0xcf, 0xb2, 0xc3, 0xb5, 0x7a, 0x91,
    0x24, 0x08, 0xe8, 0xa8, 0x60, 0xfc, 0x69, 0x50, 0xaa, 0xd0, 0xa0, 0x7d,
    0xa1, 0x89, 0x62, 0x97, 0x54, 0x5b, 0x1e, 0x95, 0xe0, 0xff, 0x64, 0xd2,
    0x10, 0xc4, 0x00, 0x48, 0xa3, 0xf7, 0x75, 0xdb, 0x8a, 0x03, 0xe6, 0xda,
    0x09, 0x3f, 0xdd, 0x94, 0x87, 0x5c, 0x83, 0x02, 0xcd, 0x4a, 0x90, 0x33,
    0x73, 0x67, 0xf6, 0xf3, 0x9d, 0x7f, 0xbf, 0xe2, 0x52, 0x9b, 0xd8, 0x26,
    0xc8, 0x37, 0xc6, 0x3b, 0x81, 0x96, 0x6f, 0x4b, 0x13, 0xbe, 0x63, 0x2e,
    0xe9, 0x79, 0xa7, 0x8c, 0x9f, 0x6e, 0xbc, 0x8e, 0x29, 0xf5, 0xf9, 0xb6,
    0x2f, 0xfd, 0xb4, 0x59, 0x78, 0x98, 0x06, 0x6a, 0xe7, 0x46, 0x71, 0xba,
    0xd4, 0x25, 0xab, 0x42, 0x88, 0xa2, 0x8d, 0xfa, 0x72, 0x07, 0xb9, 0x55,
    0xf8, 0xee, 0xac, 0x0a, 0x36, 0x49, 0x2a, 0x68, 0x3c, 0x38, 0xf1, 0xa4,
    0x40, 0x28, 0xd3, 0x7b, 0xbb, 0xc9, 0x43, 0xc1, 0x15, 0xe3, 0xad, 0xf4,
    0x77, 0xc7, 0x80, 0x9e};

static uint8_t rotl8(uint8_t v, unsigned n)
{
    return (uint8_t)((v << n) | (v >> (8 - n)));
}

static uint32_t rotl32(uint32_t v, unsigned n)
{
    return (v << n) | (v >> (32 - n));
}

static uint8_t sbox2(uint8_t x)
{
    return rotl8(sbox1[x], 1);
}

static uint8_t sbox3(uint8_t x)
{
    return rotl8(sbox1[x], 7);
}

static uint8_t sbox4(uint8_t x)
{
    return sbox1[rotl8(x, 1)];
}

static uint64_t be64(const uint8_t *p)
{
    uint64_t v = 0;
    size_t i;
    for (i = 0; i < 8; ++i)
        v = (v << 8) | p[i];
    return v;
}

static void put_be64(uint8_t *p, uint64_t v)
{
    size_t i;
    for (i = 0; i < 8; ++i)
        p[7 - i] = (uint8_t)(v >> (8 * i));
}

/* F-function, RFC 3713 2.4.1. */
static uint64_t f(uint64_t in, uint64_t ke)
{
    const uint64_t x = in ^ ke;
    const uint8_t t1 = sbox1[(x >> 56) & 0xff];
    const uint8_t t2 = sbox2((uint8_t)((x >> 48) & 0xff));
    const uint8_t t3 = sbox3((uint8_t)((x >> 40) & 0xff));
    const uint8_t t4 = sbox4((uint8_t)((x >> 32) & 0xff));
    const uint8_t t5 = sbox2((uint8_t)((x >> 24) & 0xff));
    const uint8_t t6 = sbox3((uint8_t)((x >> 16) & 0xff));
    const uint8_t t7 = sbox4((uint8_t)((x >> 8) & 0xff));
    const uint8_t t8 = sbox1[x & 0xff];

    const uint8_t y1 = t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8;
    const uint8_t y2 = t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8;
    const uint8_t y3 = t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8;
    const uint8_t y4 = t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7;
    const uint8_t y5 = t1 ^ t2 ^ t6 ^ t7 ^ t8;
    const uint8_t y6 = t2 ^ t3 ^ t5 ^ t7 ^ t8;
    const uint8_t y7 = t3 ^ t4 ^ t5 ^ t6 ^ t8;
    const uint8_t y8 = t1 ^ t4 ^ t5 ^ t6 ^ t7;

    return (uint64_t)y1 << 56 | (uint64_t)y2 << 48 | (uint64_t)y3 << 40 |
           (uint64_t)y4 << 32 | (uint64_t)y5 << 24 | (uint64_t)y6 << 16 |
           (uint64_t)y7 << 8 | y8;
}

static uint64_t fl(uint64_t in, uint64_t ke)
{
    uint32_t x1 = (uint32_t)(in >> 32);
    uint32_t x2 = (uint32_t)in;
    const uint32_t k1 = (uint32_t)(ke >> 32);
    const uint32_t k2 = (uint32_t)ke;
    x2 ^= rotl32(x1 & k1, 1);
    x1 ^= x2 | k2;
    return (uint64_t)x1 << 32 | x2;
}

static uint64_t flinv(uint64_t in, uint64_t ke)
{
    uint32_t y1 = (uint32_t)(in >> 32);
    uint32_t y2 = (uint32_t)in;
    const uint32_t k1 = (uint32_t)(ke >> 32);
    const uint32_t k2 = (uint32_t)ke;
    y1 ^= y2 | k2;
    y2 ^= rotl32(y1 & k1, 1);
    return (uint64_t)y1 << 32 | y2;
}

typedef struct u128
{
    uint64_t hi;
    uint64_t lo;
} u128;

static u128 rol128(u128 x, unsigned n)
{
    u128 out;
    n %= 128;
    if (n == 0)
        return x;
    if (n == 64)
    {
        out.hi = x.lo;
        out.lo = x.hi;
        return out;
    }
    if (n < 64)
    {
        out.hi = (x.hi << n) | (x.lo >> (64 - n));
        out.lo = (x.lo << n) | (x.hi >> (64 - n));
        return out;
    }
    n -= 64;
    out.hi = (x.lo << n) | (x.hi >> (64 - n));
    out.lo = (x.hi << n) | (x.lo >> (64 - n));
    return out;
}

#define SIGMA1 0xA09E667F3BCC908Bull
#define SIGMA2 0xB67AE8584CAA73B2ull
#define SIGMA3 0xC6EF372FE94F82BEull
#define SIGMA4 0x54FF53A5F1D36F1Cull
#define SIGMA5 0x10E527FADE682D1Dull
#define SIGMA6 0xB05688C2B3E6C1FDull

static u128 make_ka(u128 kl, u128 kr)
{
    uint64_t d1 = kl.hi ^ kr.hi;
    uint64_t d2 = kl.lo ^ kr.lo;
    u128 out;
    d2 ^= f(d1, SIGMA1);
    d1 ^= f(d2, SIGMA2);
    d1 ^= kl.hi;
    d2 ^= kl.lo;
    d2 ^= f(d1, SIGMA3);
    d1 ^= f(d2, SIGMA4);
    out.hi = d1;
    out.lo = d2;
    return out;
}

static u128 make_kb(u128 ka, u128 kr)
{
    uint64_t d1 = ka.hi ^ kr.hi;
    uint64_t d2 = ka.lo ^ kr.lo;
    u128 out;
    d2 ^= f(d1, SIGMA5);
    d1 ^= f(d2, SIGMA6);
    out.hi = d1;
    out.lo = d2;
    return out;
}

void camellia_init(camellia_ctx *c, const uint8_t *key, size_t key_len)
{
    const u128 kl = {be64(key), be64(key + 8)};
    u128 kr = {0, 0};
    u128 ka;
    u128 kb;
    u128 t;

    if (key_len == 24)
    {
        const uint64_t right = be64(key + 16);
        kr.hi = right;
        kr.lo = ~right;
    }
    else if (key_len == 32)
    {
        kr.hi = be64(key + 16);
        kr.lo = be64(key + 24);
    }

    ka = make_ka(kl, kr);

    if (key_len == 16)
    {
        c->groups = 3;
        t = rol128(kl, 0);
        c->kw[0] = t.hi;
        c->kw[1] = t.lo;
        t = rol128(ka, 0);
        c->k[0] = t.hi;
        c->k[1] = t.lo;
        t = rol128(kl, 15);
        c->k[2] = t.hi;
        c->k[3] = t.lo;
        t = rol128(ka, 15);
        c->k[4] = t.hi;
        c->k[5] = t.lo;
        t = rol128(ka, 30);
        c->ke[0] = t.hi;
        c->ke[1] = t.lo;
        t = rol128(kl, 45);
        c->k[6] = t.hi;
        c->k[7] = t.lo;
        t = rol128(ka, 45);
        c->k[8] = t.hi;
        /* RFC 3713's table really does take k10 from KL <<< 60, not from the
         * lower half of KA <<< 45; the two halves interleave. */
        c->k[9] = rol128(kl, 60).lo;
        t = rol128(ka, 60);
        c->k[10] = t.hi;
        c->k[11] = t.lo;
        t = rol128(kl, 77);
        c->ke[2] = t.hi;
        c->ke[3] = t.lo;
        t = rol128(kl, 94);
        c->k[12] = t.hi;
        c->k[13] = t.lo;
        t = rol128(ka, 94);
        c->k[14] = t.hi;
        c->k[15] = t.lo;
        t = rol128(kl, 111);
        c->k[16] = t.hi;
        c->k[17] = t.lo;
        t = rol128(ka, 111);
        c->kw[2] = t.hi;
        c->kw[3] = t.lo;
        return;
    }

    c->groups = 4;
    kb = make_kb(ka, kr);
    t = rol128(kl, 0);
    c->kw[0] = t.hi;
    c->kw[1] = t.lo;
    t = rol128(kb, 0);
    c->k[0] = t.hi;
    c->k[1] = t.lo;
    t = rol128(kr, 15);
    c->k[2] = t.hi;
    c->k[3] = t.lo;
    t = rol128(ka, 15);
    c->k[4] = t.hi;
    c->k[5] = t.lo;
    t = rol128(kr, 30);
    c->ke[0] = t.hi;
    c->ke[1] = t.lo;
    t = rol128(kb, 30);
    c->k[6] = t.hi;
    c->k[7] = t.lo;
    t = rol128(kl, 45);
    c->k[8] = t.hi;
    c->k[9] = t.lo;
    t = rol128(ka, 45);
    c->k[10] = t.hi;
    c->k[11] = t.lo;
    t = rol128(kl, 60);
    c->ke[2] = t.hi;
    c->ke[3] = t.lo;
    t = rol128(kr, 60);
    c->k[12] = t.hi;
    c->k[13] = t.lo;
    t = rol128(kb, 60);
    c->k[14] = t.hi;
    c->k[15] = t.lo;
    t = rol128(kl, 77);
    c->k[16] = t.hi;
    c->k[17] = t.lo;
    t = rol128(ka, 77);
    c->ke[4] = t.hi;
    c->ke[5] = t.lo;
    t = rol128(kr, 94);
    c->k[18] = t.hi;
    c->k[19] = t.lo;
    t = rol128(ka, 94);
    c->k[20] = t.hi;
    c->k[21] = t.lo;
    t = rol128(kl, 111);
    c->k[22] = t.hi;
    c->k[23] = t.lo;
    t = rol128(kb, 111);
    c->kw[2] = t.hi;
    c->kw[3] = t.lo;
}

void camellia_encrypt(const void *v, const uint8_t in[16], uint8_t out[16])
{
    const camellia_ctx *c = (const camellia_ctx *)v;
    uint64_t d1 = be64(in) ^ c->kw[0];
    uint64_t d2 = be64(in + 8) ^ c->kw[1];
    size_t g;

    for (g = 0; g < c->groups; ++g)
    {
        size_t j;
        for (j = 0; j < 6; ++j)
        {
            const size_t r = 6 * g + j;
            if (r % 2 == 0)
                d2 ^= f(d1, c->k[r]);
            else
                d1 ^= f(d2, c->k[r]);
        }
        if (g + 1 < c->groups)
        {
            d1 = fl(d1, c->ke[2 * g]);
            d2 = flinv(d2, c->ke[2 * g + 1]);
        }
    }

    d2 ^= c->kw[2];
    d1 ^= c->kw[3];

    put_be64(out, d2);
    put_be64(out + 8, d1);
}
