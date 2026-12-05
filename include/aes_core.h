/* SPDX-License-Identifier: GPL-2.0-only */

/* AES (FIPS 197), forward direction only: CMAC never decrypts. */

#ifndef TSUBAKI_AES_CORE_H
#define TSUBAKI_AES_CORE_H

#include <stddef.h>
#include <stdint.h>

typedef struct aes_ctx
{
    uint8_t rk[240];
    size_t rounds;
} aes_ctx;

void aes_init(aes_ctx *c, const uint8_t *key, size_t key_len);
/* Matches cmac_encrypt_fn so the shared CMAC can call it directly. */
void aes_encrypt(const void *cipher, const uint8_t in[16], uint8_t out[16]);

#endif
