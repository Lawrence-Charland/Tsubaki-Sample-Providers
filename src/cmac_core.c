/* SPDX-License-Identifier: GPL-2.0-only */

#include "cmac_core.h"

#include <string.h>

/* Doubling in GF(2^128) with the polynomial x^128 + x^7 + x^2 + x + 1, which
 * SP 800-38B fixes for every 128-bit block cipher. */
static void dbl(uint8_t out[CMAC_BLOCK_LEN], const uint8_t in[CMAC_BLOCK_LEN])
{
    uint8_t carry = 0;
    size_t i;

    for (i = 0; i < CMAC_BLOCK_LEN; ++i)
    {
        const size_t j = CMAC_BLOCK_LEN - 1 - i;
        out[j] = (uint8_t)((in[j] << 1) | carry);
        carry = (uint8_t)(in[j] >> 7);
    }
    if (carry)
        out[CMAC_BLOCK_LEN - 1] ^= 0x87;
}

static void process(cmac_state *s, const uint8_t block[CMAC_BLOCK_LEN])
{
    uint8_t mixed[CMAC_BLOCK_LEN];
    size_t i;

    for (i = 0; i < CMAC_BLOCK_LEN; ++i)
        mixed[i] = (uint8_t)(s->x[i] ^ block[i]);
    s->encrypt(s->cipher, mixed, s->x);
}

void cmac_init(cmac_state *s, const void *cipher, cmac_encrypt_fn encrypt)
{
    static const uint8_t zero[CMAC_BLOCK_LEN] = {0};
    uint8_t l[CMAC_BLOCK_LEN];

    s->cipher = cipher;
    s->encrypt = encrypt;
    encrypt(cipher, zero, l);
    dbl(s->k1, l);
    dbl(s->k2, s->k1);
    memset(s->x, 0, sizeof s->x);
    memset(s->buf, 0, sizeof s->buf);
    s->buf_len = 0;
}

/* The last block stays buffered so final can mask it with K1 or K2, which is
 * what separates a complete final block from a padded one. */
void cmac_update(cmac_state *s, const uint8_t *input, size_t input_len)
{
    while (input_len > 0)
    {
        size_t space;
        size_t take;
        if (s->buf_len == CMAC_BLOCK_LEN)
        {
            process(s, s->buf);
            s->buf_len = 0;
        }
        space = CMAC_BLOCK_LEN - s->buf_len;
        take = input_len < space ? input_len : space;
        memcpy(s->buf + s->buf_len, input, take);
        s->buf_len += take;
        input += take;
        input_len -= take;
    }
}

void cmac_final(cmac_state *s, uint8_t out[CMAC_BLOCK_LEN])
{
    uint8_t last[CMAC_BLOCK_LEN];
    size_t i;

    memset(last, 0, sizeof last);
    if (s->buf_len == CMAC_BLOCK_LEN)
    {
        for (i = 0; i < CMAC_BLOCK_LEN; ++i)
            last[i] = (uint8_t)(s->buf[i] ^ s->k1[i]);
    }
    else
    {
        memcpy(last, s->buf, s->buf_len);
        last[s->buf_len] = 0x80;
        for (i = 0; i < CMAC_BLOCK_LEN; ++i)
            last[i] ^= s->k2[i];
    }
    process(s, last);
    memcpy(out, s->x, CMAC_BLOCK_LEN);
}
