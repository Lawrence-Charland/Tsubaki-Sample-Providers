/* SPDX-License-Identifier: GPL-2.0-only */

/* CMAC (NIST SP 800-38B) over any 128-bit block cipher. The cipher is
 * supplied as an opaque context plus one encryption entry point, so AES,
 * Camellia, ARIA, SEED and SM4 share this code. */

#ifndef TSUBAKI_CMAC_CORE_H
#define TSUBAKI_CMAC_CORE_H

#include <stddef.h>
#include <stdint.h>

#define CMAC_BLOCK_LEN 16u

typedef void (*cmac_encrypt_fn)(const void *cipher, const uint8_t in[CMAC_BLOCK_LEN],
                                uint8_t out[CMAC_BLOCK_LEN]);

typedef struct cmac_state
{
    uint8_t k1[CMAC_BLOCK_LEN];
    uint8_t k2[CMAC_BLOCK_LEN];
    uint8_t x[CMAC_BLOCK_LEN];
    uint8_t buf[CMAC_BLOCK_LEN];
    size_t buf_len;
    const void *cipher;
    cmac_encrypt_fn encrypt;
} cmac_state;

void cmac_init(cmac_state *s, const void *cipher, cmac_encrypt_fn encrypt);
void cmac_update(cmac_state *s, const uint8_t *data, size_t len);
void cmac_final(cmac_state *s, uint8_t out[CMAC_BLOCK_LEN]);

#endif
