/* SPDX-License-Identifier: GPL-2.0-only */

#include "hmac_sm3.h"

#include <string.h>

void hmac_sm3_init(hmac_sm3_state *h, const uint8_t *key, size_t key_len)
{
    uint8_t k[SM3_BLOCK_LEN];
    uint8_t ipad[SM3_BLOCK_LEN];
    size_t i;

    memset(k, 0, sizeof k);
    if (key_len > SM3_BLOCK_LEN)
    {
        sm3_state kh;
        sm3_init(&kh);
        sm3_update(&kh, key, key_len);
        sm3_final(&kh, k);
    }
    else if (key_len > 0)
    {
        memcpy(k, key, key_len);
    }

    for (i = 0; i < SM3_BLOCK_LEN; ++i)
    {
        ipad[i] = (uint8_t)(k[i] ^ 0x36);
        h->opad[i] = (uint8_t)(k[i] ^ 0x5c);
    }
    sm3_init(&h->inner);
    sm3_update(&h->inner, ipad, sizeof ipad);
}

void hmac_sm3_update(hmac_sm3_state *h, const uint8_t *data, size_t len)
{
    sm3_update(&h->inner, data, len);
}

void hmac_sm3_final(const hmac_sm3_state *h, uint8_t out[SM3_DIGEST_LEN])
{
    uint8_t inner_digest[SM3_DIGEST_LEN];
    sm3_state outer;

    sm3_final(&h->inner, inner_digest);
    sm3_init(&outer);
    sm3_update(&outer, h->opad, SM3_BLOCK_LEN);
    sm3_update(&outer, inner_digest, sizeof inner_digest);
    sm3_final(&outer, out);
}
