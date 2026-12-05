/* SPDX-License-Identifier: GPL-2.0-only */

/* Camellia (RFC 3713, ISO/IEC 18033-3): 128-bit block, 128/192/256-bit key,
 * forward direction only. SBOX2..4 are byte rotations of SBOX1, so only one
 * table is carried. */

#ifndef TSUBAKI_CAMELLIA_CORE_H
#define TSUBAKI_CAMELLIA_CORE_H

#include <stddef.h>
#include <stdint.h>

typedef struct camellia_ctx
{
    uint64_t kw[4];
    uint64_t k[24];
    uint64_t ke[6];
    size_t groups;
} camellia_ctx;

void camellia_init(camellia_ctx *c, const uint8_t *key, size_t key_len);
void camellia_encrypt(const void *cipher, const uint8_t in[16], uint8_t out[16]);

#endif
