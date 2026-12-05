/* SPDX-License-Identifier: GPL-2.0-only */

/* HMAC over the BLAKE2 core, using the full-width digest as RFC 2104 wants.
 * A key longer than the block is hashed first. */

#ifndef TSUBAKI_HMAC_BLAKE2_H
#define TSUBAKI_HMAC_BLAKE2_H

#include "blake2_core.h"

#include <stddef.h>
#include <stdint.h>

typedef struct hmac_blake2_state
{
    blake2_state inner;
    uint8_t opad[BLAKE2_MAX_BLOCK];
    int is64;
} hmac_blake2_state;

void hmac_blake2_init(hmac_blake2_state *h, int is64, const uint8_t *key,
                      size_t key_len);
void hmac_blake2_update(hmac_blake2_state *h, const uint8_t *data, size_t len);
/* Writes 64 bytes for BLAKE2b, 32 for BLAKE2s. */
void hmac_blake2_final(const hmac_blake2_state *h, uint8_t *out);

#endif
