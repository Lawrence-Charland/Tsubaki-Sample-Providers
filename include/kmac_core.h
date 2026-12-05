/* SPDX-License-Identifier: GPL-2.0-only */

/* KMAC from NIST SP 800-185: cSHAKE over a key, with the customization string
 * as an argument. The output length is part of the algorithm name. */

#ifndef TSUBAKI_KMAC_CORE_H
#define TSUBAKI_KMAC_CORE_H

#include "keccak_core.h"

#include <stddef.h>
#include <stdint.h>

typedef struct kmac_state
{
    keccak_sponge sp;
    size_t out_len;
} kmac_state;

/* Returns 0 on success, ENOMEM if a prefix cannot be built. */
int kmac_init(kmac_state *s, size_t rate, size_t out_len, const uint8_t *key,
              size_t key_len, const uint8_t *custom, size_t custom_len);
void kmac_update(kmac_state *s, const uint8_t *data, size_t len);
void kmac_final(const kmac_state *s, uint8_t *out);

#endif
