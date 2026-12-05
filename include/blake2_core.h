/* SPDX-License-Identifier: GPL-2.0-only */

/* BLAKE2b and BLAKE2s (RFC 7693) with the parameter block exposed: digest
 * length, 16-byte salt, 16-byte personalization, and optionally BLAKE2's own
 * keyed mode. Both widths differ only in word size, block size, rotation
 * constants and round count. */

#ifndef TSUBAKI_BLAKE2_CORE_H
#define TSUBAKI_BLAKE2_CORE_H

#include <stddef.h>
#include <stdint.h>

#define BLAKE2_MAX_BLOCK 128u
#define BLAKE2_MAX_OUT 64u

typedef struct blake2_state
{
    int is64;
    uint64_t h64[8];
    uint32_t h32[8];
    uint64_t t_low;
    uint64_t t_high;
    uint8_t buffer[BLAKE2_MAX_BLOCK];
    size_t buffer_len;
    size_t out_len;
} blake2_state;

/* `key` is BLAKE2's own keyed mode, not HMAC: it must hold `key_len` bytes
 * when key_len is non-zero. Callers validate the length against max_out. */
void blake2_init(blake2_state *s, int is64, size_t out_len,
                 const uint8_t salt[16], const uint8_t personal[16],
                 const uint8_t *key, size_t key_len);
void blake2_update(blake2_state *s, const uint8_t *data, size_t len);
/* Writes `out_len` bytes, the value chosen at init. */
void blake2_final(const blake2_state *s, uint8_t *out);

size_t blake2_block_bytes(int is64);
size_t blake2_max_out(int is64);

#endif
