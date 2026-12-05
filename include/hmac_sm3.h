/* SPDX-License-Identifier: GPL-2.0-only */

/* HMAC-SM3 (RFC 2104 over GB/T 32905-2016), 32-byte tag. A key longer than
 * the 64-byte block is hashed first. */

#ifndef TSUBAKI_HMAC_SM3_H
#define TSUBAKI_HMAC_SM3_H

#include "sm3_core.h"

#include <stddef.h>
#include <stdint.h>

typedef struct hmac_sm3_state
{
    sm3_state inner;
    uint8_t opad[SM3_BLOCK_LEN];
} hmac_sm3_state;

void hmac_sm3_init(hmac_sm3_state *h, const uint8_t *key, size_t key_len);
void hmac_sm3_update(hmac_sm3_state *h, const uint8_t *data, size_t len);
void hmac_sm3_final(const hmac_sm3_state *h, uint8_t out[SM3_DIGEST_LEN]);

#endif
