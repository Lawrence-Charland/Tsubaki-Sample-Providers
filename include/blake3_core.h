/* SPDX-License-Identifier: GPL-2.0-only */

/* BLAKE3, hash mode and keyed mode. A tree hash instead of Merkle-Damgard;
 * the chunk state and the chaining-value stack are exactly what the reference
 * describes. */

#ifndef TSUBAKI_BLAKE3_CORE_H
#define TSUBAKI_BLAKE3_CORE_H

#include <stddef.h>
#include <stdint.h>

#define B3_BLOCK_LEN 64u
#define B3_CHUNK_LEN 1024u
#define B3_DIGEST_LEN 32u
/* A 2^64-byte input is 2^54 chunks, so the stack never needs more. */
#define B3_MAX_DEPTH 54u

#define B3_FLAG_CHUNK_START 1u
#define B3_FLAG_CHUNK_END 2u
#define B3_FLAG_PARENT 4u
#define B3_FLAG_ROOT 8u
#define B3_FLAG_KEYED_HASH 16u

typedef struct b3_chunk
{
    uint32_t cv[8];
    uint64_t counter;
    uint32_t base_flags;
    uint8_t buf[B3_BLOCK_LEN];
    size_t buf_len;
    size_t blocks_compressed;
} b3_chunk;

typedef struct b3_hasher
{
    uint32_t key_cv[8];
    uint32_t base_flags;
    b3_chunk chunk;
    uint32_t stack[B3_MAX_DEPTH][8];
    size_t stack_len;
} b3_hasher;

/* `key` is 32 bytes in keyed mode and ignored otherwise. */
void b3_init(b3_hasher *h, const uint8_t *key);
void b3_init_keyed(b3_hasher *h, const uint8_t key[32]);
void b3_update(b3_hasher *h, const uint8_t *data, size_t len);
void b3_final(const b3_hasher *h, uint8_t out[B3_DIGEST_LEN]);

#endif
