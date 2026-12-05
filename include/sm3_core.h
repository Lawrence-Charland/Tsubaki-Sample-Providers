/* SPDX-License-Identifier: GPL-2.0-only */

/* SM3 (GB/T 32905-2016), shared by the unkeyed module and HMAC-SM3. */

#ifndef TSUBAKI_SM3_CORE_H
#define TSUBAKI_SM3_CORE_H

#include <stddef.h>
#include <stdint.h>

#define SM3_BLOCK_LEN 64u
#define SM3_DIGEST_LEN 32u

typedef struct sm3_state
{
    uint32_t state[8];
    uint8_t buf[SM3_BLOCK_LEN];
    size_t buf_len;
    uint64_t total_len;
} sm3_state;

void sm3_init(sm3_state *s);
void sm3_update(sm3_state *s, const uint8_t *data, size_t len);
void sm3_final(const sm3_state *s, uint8_t out[SM3_DIGEST_LEN]);

#endif
