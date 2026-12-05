/* SPDX-License-Identifier: GPL-2.0-only */

#include "hmac_blake2.h"

#include <string.h>

void hmac_blake2_init(hmac_blake2_state *h, int is64, const uint8_t *key,
                      size_t key_len)
{
    static const uint8_t zero16[16] = {0};
    const size_t block_bytes = blake2_block_bytes(is64);
    const size_t max_out = blake2_max_out(is64);
    uint8_t k[BLAKE2_MAX_BLOCK];
    uint8_t ipad[BLAKE2_MAX_BLOCK];
    size_t i;

    h->is64 = is64;
    memset(k, 0, sizeof k);
    if (key_len > block_bytes)
    {
        blake2_state kh;
        blake2_init(&kh, is64, max_out, zero16, zero16, NULL, 0);
        blake2_update(&kh, key, key_len);
        blake2_final(&kh, k);
    }
    else if (key_len > 0)
    {
        memcpy(k, key, key_len);
    }

    for (i = 0; i < block_bytes; ++i)
    {
        ipad[i] = (uint8_t)(k[i] ^ 0x36);
        h->opad[i] = (uint8_t)(k[i] ^ 0x5c);
    }
    blake2_init(&h->inner, is64, max_out, zero16, zero16, NULL, 0);
    blake2_update(&h->inner, ipad, block_bytes);
}

void hmac_blake2_update(hmac_blake2_state *h, const uint8_t *data, size_t len)
{
    blake2_update(&h->inner, data, len);
}

void hmac_blake2_final(const hmac_blake2_state *h, uint8_t *out)
{
    static const uint8_t zero16[16] = {0};
    const size_t block_bytes = blake2_block_bytes(h->is64);
    const size_t max_out = blake2_max_out(h->is64);
    uint8_t inner_digest[BLAKE2_MAX_OUT];
    blake2_state outer;

    blake2_final(&h->inner, inner_digest);
    blake2_init(&outer, h->is64, max_out, zero16, zero16, NULL, 0);
    blake2_update(&outer, h->opad, block_bytes);
    blake2_update(&outer, inner_digest, max_out);
    blake2_final(&outer, out);
}
