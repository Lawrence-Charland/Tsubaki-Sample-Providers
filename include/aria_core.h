/* SPDX-License-Identifier: GPL-2.0-only */

/* ARIA (RFC 5794, KS X 1213): 128-bit block, 128/192/256-bit key, forward
 * direction only. SB1 is the AES S-box and SB3 is its inverse; SB4 is the
 * inverse of SB2. The inverses are precomputed here so no table is built at
 * run time. */

#ifndef TSUBAKI_ARIA_CORE_H
#define TSUBAKI_ARIA_CORE_H

#include <stddef.h>
#include <stdint.h>

typedef struct aria_ctx
{
    uint8_t ek[17][16];
    size_t rounds;
} aria_ctx;

void aria_init(aria_ctx *c, const uint8_t *key, size_t key_len);
void aria_encrypt(const void *cipher, const uint8_t in[16], uint8_t out[16]);

#endif
