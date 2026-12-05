/* SPDX-License-Identifier: GPL-2.0-only */

/* Keccak-f[1600] and the sponge, parameterised by rate, output length, domain
 * byte and round count, so every member of the family shares one core. */

#ifndef TSUBAKI_KECCAK_CORE_H
#define TSUBAKI_KECCAK_CORE_H

#include <stddef.h>
#include <stdint.h>

/* 168 bytes is the widest rate used here; 200 leaves room for the rest. */
#define KECCAK_MAX_RATE 200u

typedef struct keccak_sponge
{
    uint64_t state[25];
    uint8_t buf[KECCAK_MAX_RATE];
    size_t buf_len;
    size_t rate;
    uint8_t domain;
    unsigned rounds;
} keccak_sponge;

void keccak_init(keccak_sponge *s, size_t rate, uint8_t domain,
                 unsigned rounds);
void keccak_update(keccak_sponge *s, const uint8_t *data, size_t len);
void keccak_final(const keccak_sponge *s, uint8_t *out, size_t out_len);

#endif
