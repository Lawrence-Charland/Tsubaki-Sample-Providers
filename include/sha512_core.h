/* SPDX-License-Identifier: GPL-2.0-only */

/* SHA-512 and the SHA-512/t truncations, shared by every module that needs
 * them. The initial value is a parameter because SHA-512/224 and SHA-512/256
 * differ from SHA-512 in nothing else. */

#ifndef TSUBAKI_SHA512_CORE_H
#define TSUBAKI_SHA512_CORE_H

#include <stddef.h>
#include <stdint.h>

#define SHA512_BLOCK_LEN 128u
#define SHA512_MAX_DIGEST 64u

typedef struct sha512_state
{
    uint64_t state[8];
    uint8_t buf[SHA512_BLOCK_LEN];
    size_t buf_len;
    /* Message length in bytes as a 128-bit counter: lo wraps, hi counts. */
    uint64_t lo;
    uint64_t hi;
} sha512_state;

extern const uint64_t sha512_iv_224[8];
extern const uint64_t sha512_iv_256[8];

void sha512_init(sha512_state *s, const uint64_t iv[8]);
void sha512_update(sha512_state *s, const uint8_t *input, size_t len);
void sha512_final(const sha512_state *s, uint8_t *out, size_t out_len);

#endif
