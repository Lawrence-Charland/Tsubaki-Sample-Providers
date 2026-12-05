/* SPDX-License-Identifier: GPL-2.0-only */

#include "hmac_sha512.h"

#include <string.h>

void hmac_sha512_init(hmac_sha512_state *h, const uint8_t *key, size_t key_len,
                      const uint64_t iv[8], size_t digest_len)
{
    uint8_t k[SHA512_BLOCK_LEN];
    uint8_t ipad[SHA512_BLOCK_LEN];
    size_t i;

    memcpy(h->iv, iv, sizeof h->iv);
    memset(k, 0, sizeof k);
    if (key_len > SHA512_BLOCK_LEN)
    {
        sha512_state kh;
        uint8_t digest[SHA512_MAX_DIGEST];
        sha512_init(&kh, iv);
        sha512_update(&kh, key, key_len);
        sha512_final(&kh, digest, digest_len);
        memcpy(k, digest, digest_len);
    }
    else
    {
        if (key_len > 0)
            memcpy(k, key, key_len);
    }

    for (i = 0; i < SHA512_BLOCK_LEN; ++i)
    {
        ipad[i] = (uint8_t)(k[i] ^ 0x36);
        h->opad[i] = (uint8_t)(k[i] ^ 0x5c);
    }
    sha512_init(&h->inner, iv);
    sha512_update(&h->inner, ipad, sizeof ipad);
}

void hmac_sha512_update(hmac_sha512_state *h, const uint8_t *data, size_t len)
{
    sha512_update(&h->inner, data, len);
}

void hmac_sha512_final(const hmac_sha512_state *h, uint8_t *out,
                       size_t out_len)
{
    uint8_t inner_digest[SHA512_MAX_DIGEST];
    uint8_t outer_digest[SHA512_MAX_DIGEST];
    sha512_state outer;

    sha512_final(&h->inner, inner_digest, out_len);
    sha512_init(&outer, h->iv);
    sha512_update(&outer, h->opad, SHA512_BLOCK_LEN);
    sha512_update(&outer, inner_digest, out_len);
    sha512_final(&outer, outer_digest, out_len);
    memcpy(out, outer_digest, out_len);
}
