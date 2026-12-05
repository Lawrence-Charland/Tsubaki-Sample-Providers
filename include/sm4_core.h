/* SPDX-License-Identifier: GPL-2.0-only */

/* SM4 (GB/T 32907-2016) block cipher, 128-bit block, 128-bit key. */

#ifndef TSUBAKI_SM4_CORE_H
#define TSUBAKI_SM4_CORE_H

#include <stddef.h>
#include <stdint.h>

typedef struct sm4_ctx
{
    uint32_t rk[32];
} sm4_ctx;

void sm4_init(sm4_ctx *c, const uint8_t *key, size_t key_len);
/* Matches cmac_encrypt_fn so the shared CMAC can call it directly. */
void sm4_encrypt(const void *cipher, const uint8_t in[16], uint8_t out[16]);

#endif
