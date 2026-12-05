/* SPDX-License-Identifier: GPL-2.0-only */

/* A CRC as the catalogue defines it: polynomial, initial value, input and
 * output reflection, and a final XOR. The tables are generated data (see
 * crc_tables.inc), so nothing is built or locked at run time. */

#ifndef TSUBAKI_CRC_CORE_H
#define TSUBAKI_CRC_CORE_H

#include <stddef.h>
#include <stdint.h>

typedef struct crc_params
{
    unsigned width;
    uint64_t poly;
    uint64_t init;
    uint64_t xorout;
    int refin;
    int refout;
    const uint32_t *table32;
    const uint64_t *table64;
} crc_params;

typedef struct crc_state
{
    const crc_params *params;
    uint64_t state;
} crc_state;

/* NULL when `name` is not a catalogue set. */
const crc_params *crc_find_params(const char *name);
const crc_params *crc_default_params(void);

void crc_init(crc_state *s, const crc_params *params);
void crc_update(crc_state *s, const uint8_t *data, size_t len);
void crc_final(const crc_state *s, uint8_t *out, size_t *out_len);

#endif
