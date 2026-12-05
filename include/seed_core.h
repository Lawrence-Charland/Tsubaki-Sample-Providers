/* SPDX-License-Identifier: GPL-2.0-only */

/* SEED (RFC 4269, KS X 1213): 128-bit block, 128-bit key, 16-round Feistel,
 * forward direction only. */

#ifndef TSUBAKI_SEED_CORE_H
#define TSUBAKI_SEED_CORE_H

#include <stddef.h>
#include <stdint.h>

typedef struct seed_ctx
{
    uint32_t k[32];
} seed_ctx;

void seed_init(seed_ctx *c, const uint8_t *key, size_t key_len);
void seed_encrypt(const void *cipher, const uint8_t in[16], uint8_t out[16]);

#endif
