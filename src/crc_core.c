/* SPDX-License-Identifier: GPL-2.0-only */

#include "crc_core.h"

#include <string.h>

#include "crc_tables.inc"

static const crc_params par_ieee = {32, 0x04C11DB7u, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                    1, 1, crc_tab_ieee, NULL};
static const crc_params par_castagnoli = {32, 0x1EDC6F41u, 0xFFFFFFFFu,
                                          0xFFFFFFFFu, 1, 1, crc_tab_castagnoli,
                                          NULL};
static const crc_params par_bzip2 = {32, 0x04C11DB7u, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                     0, 0, crc_tab_bzip2, NULL};
static const crc_params par_mpeg2 = {32, 0x04C11DB7u, 0xFFFFFFFFu, 0,
                                     0, 0, crc_tab_mpeg2, NULL};
static const crc_params par_posix = {32, 0x04C11DB7u, 0, 0xFFFFFFFFu,
                                     0, 0, crc_tab_posix, NULL};
static const crc_params par_jamcrc = {32, 0x04C11DB7u, 0xFFFFFFFFu, 0,
                                      1, 1, crc_tab_jamcrc, NULL};
static const crc_params par_xfer = {32, 0x000000AFu, 0, 0,
                                    0, 0, crc_tab_xfer, NULL};
static const crc_params par_autosar = {32, 0xF4ACFB13u, 0xFFFFFFFFu,
                                       0xFFFFFFFFu, 1, 1, crc_tab_autosar, NULL};
static const crc_params par_xz = {64, 0x42F0E1EBA9EA3693ull,
                                  0xFFFFFFFFFFFFFFFFull,
                                  0xFFFFFFFFFFFFFFFFull, 1, 1, NULL, crc_tab_xz};

const crc_params *crc_default_params(void)
{
    return &par_ieee;
}

const crc_params *crc_find_params(const char *name)
{
    if (strcmp(name, "ieee") == 0)
        return &par_ieee;
    if (strcmp(name, "castagnoli") == 0)
        return &par_castagnoli;
    if (strcmp(name, "bzip2") == 0)
        return &par_bzip2;
    if (strcmp(name, "mpeg2") == 0)
        return &par_mpeg2;
    if (strcmp(name, "posix") == 0)
        return &par_posix;
    if (strcmp(name, "jamcrc") == 0)
        return &par_jamcrc;
    if (strcmp(name, "xfer") == 0)
        return &par_xfer;
    if (strcmp(name, "autosar") == 0)
        return &par_autosar;
    if (strcmp(name, "xz") == 0)
        return &par_xz;
    return NULL;
}

static uint64_t reflect(uint64_t value, unsigned width)
{
    uint64_t out = 0;
    unsigned bit;
    for (bit = 0; bit < width; ++bit)
    {
        out = (out << 1) | (value & 1);
        value >>= 1;
    }
    return out;
}

void crc_init(crc_state *s, const crc_params *params)
{
    s->params = params;
    s->state = params->init;
}

void crc_update(crc_state *s, const uint8_t *data, size_t len)
{
    const crc_params *p = s->params;
    size_t i;

    if (p->width == 32)
    {
        const uint32_t *t = p->table32;
        uint32_t v = (uint32_t)s->state;
        for (i = 0; i < len; ++i)
        {
            if (p->refin)
                v = t[(v ^ data[i]) & 0xff] ^ (v >> 8);
            else
                v = t[((v >> 24) ^ data[i]) & 0xff] ^ (v << 8);
        }
        s->state = v;
    }
    else
    {
        const uint64_t *t = p->table64;
        uint64_t v = s->state;
        for (i = 0; i < len; ++i)
        {
            if (p->refin)
                v = t[(v ^ data[i]) & 0xff] ^ (v >> 8);
            else
                v = t[((v >> 56) ^ data[i]) & 0xff] ^ (v << 8);
        }
        s->state = v;
    }
}

void crc_final(const crc_state *s, uint8_t *out, size_t *out_len)
{
    const crc_params *p = s->params;
    const size_t bytes = p->width / 8;
    uint64_t value = s->state;
    size_t i;

    /* The register is reflected only when the two flags disagree, because a
     * reflected table already leaves it in the output orientation. */
    if (p->refin != p->refout)
        value = reflect(value, p->width);
    value ^= p->xorout;
    for (i = 0; i < bytes; ++i)
        out[i] = (uint8_t)(value >> (8 * (bytes - 1 - i)));
    *out_len = bytes;
}
