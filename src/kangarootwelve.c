/* SPDX-License-Identifier: GPL-2.0-only */

#include "kangarootwelve.h"

#include <string.h>

/* RFC 9861 section 3.3. Not the same as SP 800-185's right_encode: for x = 0
 * it yields a single 00 byte, while right_encode would give 00 01. */
static size_t length_encode(uint8_t *out, uint64_t x)
{
    size_t n = 0;
    size_t i;
    uint64_t v;

    for (v = x; v > 0; v >>= 8)
        ++n;
    for (i = 0; i < n; ++i)
        out[i] = (uint8_t)(x >> (8 * (n - 1 - i)));
    out[n] = (uint8_t)n;
    return n + 1;
}

static void flush_leaf(kt_state *s)
{
    keccak_sponge leaf;
    uint8_t cv[KT_MAX_CV];

    keccak_init(&leaf, s->rate, 0x0b, 12);
    keccak_update(&leaf, s->buf, s->buf_len);
    keccak_final(&leaf, cv, s->cv_len);
    keccak_update(&s->root, cv, s->cv_len);
    ++s->leaves;
    s->buf_len = 0;
}

static void enter_tree(kt_state *s)
{
    static const uint8_t marker[8] = {0x03, 0, 0, 0, 0, 0, 0, 0};

    s->tree = 1;
    keccak_update(&s->root, s->buf, KT_CHUNK);
    keccak_update(&s->root, marker, sizeof marker);
    s->buf_len = 0;
}

void kt_init(kt_state *s, size_t rate, size_t out_len, size_t cv_len,
             const uint8_t *customization, size_t customization_len)
{
    s->buf_len = 0;
    s->tree = 0;
    s->leaves = 0;
    s->rate = rate;
    s->out_len = out_len;
    s->cv_len = cv_len;
    s->customization = customization;
    s->customization_len = customization_len;
    keccak_init(&s->root, rate, 0x06, 12);
}

void kt_update(kt_state *s, const uint8_t *input, size_t input_len)
{
    if (input_len == 0)
        return;

    if (!s->tree)
    {
        const size_t space = KT_CHUNK - s->buf_len;
        const size_t take = input_len < space ? input_len : space;
        memcpy(s->buf + s->buf_len, input, take);
        s->buf_len += take;
        input += take;
        input_len -= take;

        /* A full 8192-byte head only starts a tree when something follows it;
         * otherwise the message still fits one node. */
        if (s->buf_len < KT_CHUNK || input_len == 0)
            return;
        enter_tree(s);
    }

    while (input_len > 0)
    {
        const size_t space = KT_CHUNK - s->buf_len;
        const size_t take = input_len < space ? input_len : space;
        memcpy(s->buf + s->buf_len, input, take);
        s->buf_len += take;
        input += take;
        input_len -= take;
        if (s->buf_len == KT_CHUNK)
            flush_leaf(s);
    }
}

void kt_final(kt_state *s, uint8_t *out, size_t *out_len)
{
    uint8_t custom_length[9];
    const size_t custom_length_size =
        length_encode(custom_length, s->customization_len);

    /* A full head only stayed a single node if nothing followed it, and the
     * customization suffix below counts as something. */
    if (!s->tree && s->buf_len == KT_CHUNK)
        enter_tree(s);

    if (!s->tree)
    {
        /* SingleNode: one TurboSHAKE call over the whole message. */
        keccak_sponge node;
        keccak_init(&node, s->rate, 0x07, 12);
        keccak_update(&node, s->buf, s->buf_len);
        keccak_update(&node, custom_length, custom_length_size);
        if (s->customization_len != 0)
            keccak_update(&node, s->customization, s->customization_len);
        keccak_final(&node, out, s->out_len);
        *out_len = s->out_len;
        return;
    }

    kt_update(s, custom_length, custom_length_size);
    if (s->customization_len != 0)
        kt_update(s, s->customization, s->customization_len);
    /* A non-empty buffer here is the last, short chunk. It is never empty at
     * this point, because the length byte above always lands in it. */
    if (s->buf_len > 0)
        flush_leaf(s);

    {
        uint8_t enc[9];
        static const uint8_t marker[2] = {0xff, 0xff};
        const size_t n = length_encode(enc, s->leaves);
        keccak_update(&s->root, enc, n);
        keccak_update(&s->root, marker, sizeof marker);
        keccak_final(&s->root, out, s->out_len);
        *out_len = s->out_len;
    }
}
