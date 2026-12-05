/* SPDX-License-Identifier: GPL-2.0-only */

#include "cshake_core.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* left_encode from SP 800-185 2.3.1: the byte string is big-endian, prefixed
 * with its own length in bytes. Writes at most 9 bytes. */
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

int cshake_init(cshake_state *s, size_t rate, size_t out_len,
                const uint8_t *custom, size_t custom_len)
{
    s->out_len = out_len;
    if (custom_len == 0)
    {
        keccak_init(&s->sp, rate, 0x1f, 24);
        return 0;
    }

    /* SP 800-185: cSHAKE(X, L, N, S) hashes
     * bytepad(encode_string(N) || encode_string(S), rate) || X || 00,
     * with N empty here. */
    {
        uint8_t *body = malloc(custom_len + 32);
        uint8_t head[9];
        size_t head_len;
        size_t body_len = 0;
        size_t total;

        if (body == NULL)
            return ENOMEM;

        body_len += left_encode(body + body_len, 0);
        body_len += left_encode(body + body_len, custom_len * 8);
        memcpy(body + body_len, custom, custom_len);
        body_len += custom_len;

        head_len = left_encode(head, rate);
        total = head_len + body_len;
        keccak_init(&s->sp, rate, 0x04, 24);
        keccak_update(&s->sp, head, head_len);
        keccak_update(&s->sp, body, body_len);
        free(body);

        /* bytepad pads with zeros to a multiple of the rate. */
        {
            static const uint8_t zeros[KECCAK_MAX_RATE] = {0};
            size_t rem = total % rate;
            if (rem != 0)
                keccak_update(&s->sp, zeros, rate - rem);
        }
    }
    return 0;
}

void cshake_update(cshake_state *s, const uint8_t *data, size_t len)
{
    keccak_update(&s->sp, data, len);
}

void cshake_final(const cshake_state *s, uint8_t *out)
{
    keccak_final(&s->sp, out, s->out_len);
}
