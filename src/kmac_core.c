/* SPDX-License-Identifier: GPL-2.0-only */

#include "kmac_core.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* left_encode / right_encode from SP 800-185 2.3.1. Each writes at most 9
 * bytes. */
static size_t left_encode(uint8_t *out, uint64_t x)
{
    size_t n = 1;
    size_t i;
    uint64_t v;

    for (v = x; v > 0xff; v >>= 8)
        ++n;
    out[0] = (uint8_t)n;
    for (i = 0; i < n; ++i)
        out[1 + i] = (uint8_t)(x >> (8 * (n - 1 - i)));
    return n + 1;
}

static size_t right_encode(uint8_t *out, uint64_t x)
{
    size_t n = 1;
    size_t i;
    uint64_t v;

    for (v = x; v > 0xff; v >>= 8)
        ++n;
    for (i = 0; i < n; ++i)
        out[i] = (uint8_t)(x >> (8 * (n - 1 - i)));
    out[n] = (uint8_t)n;
    return n + 1;
}

/* encode_string(S) = left_encode(len(S) * 8) || S. */
static size_t encode_string(uint8_t *out, const uint8_t *s, size_t len)
{
    size_t n = left_encode(out, len * 8);
    if (len != 0)
        memcpy(out + n, s, len);
    return n + len;
}

/* bytepad(X, w) = left_encode(w) || X || zeros to a multiple of w.
 * `out` must hold at least 9 + len + w bytes. */
static size_t bytepad(uint8_t *out, const uint8_t *x, size_t len, size_t w)
{
    size_t n = left_encode(out, w);
    size_t total;

    memcpy(out + n, x, len);
    total = n + len;
    while (total % w != 0)
        out[total++] = 0;
    return total;
}

int kmac_init(kmac_state *s, size_t rate, size_t out_len, const uint8_t *key,
              size_t key_len, const uint8_t *custom, size_t custom_len)
{
    /* Worst case per piece: 9 bytes of length prefix, the bytes themselves,
     * and up to rate - 1 bytes of padding. */
    const size_t cap = 2 * (key_len + custom_len + 2 * 9 + rate);
    uint8_t *buf = malloc(cap);
    uint8_t *piece;
    size_t total;
    size_t n;

    if (buf == NULL)
        return ENOMEM;
    piece = malloc(cap);
    if (piece == NULL)
    {
        free(buf);
        return ENOMEM;
    }

    s->out_len = out_len;
    keccak_init(&s->sp, rate, 0x04, 24);

    /* cSHAKE's function name is "KMAC"; the customization string follows it
     * inside the same bytepad. */
    n = encode_string(piece, (const uint8_t *)"KMAC", 4);
    n += encode_string(piece + n, custom, custom_len);
    total = bytepad(buf, piece, n, rate);
    keccak_update(&s->sp, buf, total);

    n = encode_string(piece, key, key_len);
    total = bytepad(buf, piece, n, rate);
    keccak_update(&s->sp, buf, total);

    free(piece);
    free(buf);
    return 0;
}

void kmac_update(kmac_state *s, const uint8_t *data, size_t len)
{
    keccak_update(&s->sp, data, len);
}

void kmac_final(const kmac_state *s, uint8_t *out)
{
    uint8_t enc[9];
    const size_t n = right_encode(enc, s->out_len * 8);
    keccak_sponge copy = s->sp;

    /* No trailing 0x00: the 0x04 domain byte already carries cSHAKE's
     * suffix, which is what the 00 in SP 800-185 amounts to. */
    keccak_update(&copy, enc, n);
    keccak_final(&copy, out, s->out_len);
}
