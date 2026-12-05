/* SPDX-License-Identifier: GPL-2.0-only */

/* cSHAKE (NIST SP 800-185) over the Keccak core. With no customization
 * string it is SHAKE by definition, and the padding domain differs, so the
 * empty case must not go through the cSHAKE path. */

#ifndef TSUBAKI_CSHAKE_CORE_H
#define TSUBAKI_CSHAKE_CORE_H

#include "keccak_core.h"

#include <stddef.h>
#include <stdint.h>

typedef struct cshake_state
{
    keccak_sponge sp;
    size_t out_len;
} cshake_state;

/* Returns 0 on success, ENOMEM if the prefix cannot be built. */
int cshake_init(cshake_state *s, size_t rate, size_t out_len,
                const uint8_t *custom, size_t custom_len);
void cshake_update(cshake_state *s, const uint8_t *data, size_t len);
void cshake_final(const cshake_state *s, uint8_t *out);

#endif
