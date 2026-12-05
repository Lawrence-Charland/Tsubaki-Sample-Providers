/* SPDX-License-Identifier: GPL-2.0-only */

/* KangarooTwelve over TurboSHAKE (RFC 9861), with the customization string
 * supplied by the caller. An empty customization string is still
 * length-prefixed, so S = M || 00, which is the plain KT128/KT256. */

#ifndef TSUBAKI_KANGAROOTWELVE_H
#define TSUBAKI_KANGAROOTWELVE_H

#include "keccak_core.h"

#include <stddef.h>
#include <stdint.h>

#define KT_CHUNK 8192u
#define KT_MAX_CV 64u

typedef struct kt_state
{
    uint8_t buf[KT_CHUNK];
    size_t buf_len;
    int tree;
    size_t leaves;
    size_t rate;
    size_t out_len;
    size_t cv_len;
    const uint8_t *customization;
    size_t customization_len;
    keccak_sponge root;
} kt_state;

void kt_init(kt_state *s, size_t rate, size_t out_len, size_t cv_len,
             const uint8_t *customization, size_t customization_len);
void kt_update(kt_state *s, const uint8_t *input, size_t input_len);
void kt_final(kt_state *s, uint8_t *out, size_t *out_len);

#endif
