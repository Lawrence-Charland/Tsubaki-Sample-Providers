/* SPDX-License-Identifier: GPL-2.0-only */

/* HMAC over the SHA-512 core, parameterised by IV and output length so the
 * two truncations share one implementation. A key longer than the block is
 * hashed first, exactly as RFC 2104 says. */

#ifndef TSUBAKI_HMAC_SHA512_H
#define TSUBAKI_HMAC_SHA512_H

#include "sha512_core.h"

#include <stddef.h>
#include <stdint.h>

typedef struct hmac_sha512_state
{
    sha512_state inner;
    uint64_t iv[8];
    uint8_t opad[SHA512_BLOCK_LEN];
} hmac_sha512_state;

void hmac_sha512_init(hmac_sha512_state *h, const uint8_t *key, size_t key_len,
                      const uint64_t iv[8], size_t digest_len);
void hmac_sha512_update(hmac_sha512_state *h, const uint8_t *data, size_t len);
void hmac_sha512_final(const hmac_sha512_state *h, uint8_t *out,
                       size_t out_len);

#endif
