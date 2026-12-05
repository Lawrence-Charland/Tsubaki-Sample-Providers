/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: Adler-32, zlib's other checksum. Faster than
 * CRC-32 and weaker; four bytes out, so it fits the listing format only
 * because the minimum width is CRC32's. */

#include "provider_abi.h"
#include "provider_common.h"

#include <stdint.h>

typedef struct adler32_state
{
    uint32_t a;
    uint32_t b;
} adler32_state;

static void adler32_init(adler32_state *s)
{
    s->a = 1;
    s->b = 0;
}

static void adler32_update(void *v, const uint8_t *input, size_t input_len)
{
    adler32_state *s = (adler32_state *)v;

    /* 5552 is the largest run that keeps the sums inside 32 bits; the modulo
     * is then taken once per run instead of once per byte. */
    while (input_len > 0)
    {
        const size_t take = input_len < 5552 ? input_len : 5552;
        size_t i;
        for (i = 0; i < take; ++i)
        {
            s->a += input[i];
            s->b += s->a;
        }
        s->a %= 65521;
        s->b %= 65521;
        input += take;
        input_len -= take;
    }
}

static void adler32_final(void *v, uint8_t *out, size_t *out_len)
{
    adler32_state *s = (adler32_state *)v;
    const uint32_t value = (s->b << 16) | s->a;

    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
    *out_len = 4;
}

static const tsubaki_hash_ops adler32_ops = {adler32_update, adler32_final};

const char *tsubaki_provider_name(void)
{
    return "adler32";
}

const char *tsubaki_algo_info(void)
{
    return "Digest:     4 bytes\n"
           "Key:        none\n"
           "Note:       Adler-32 (zlib), two sums modulo 65521. Faster than CRC-32 and\n"
           "            weaker. Not a cryptographic digest.\n"
           "            Part of tsubaki-providers:\n"
           "            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers.";
}

bool tsubaki_is_keyed(void)
{
    return false;
}

bool tsubaki_check_key(const char *key, size_t length)
{
    (void)key;
    (void)length;
    return true;
}

struct tsubaki_checksum_result tsubaki_checksum_file(const char *path,
                                                     const char *key,
                                                     size_t length)
{
    struct tsubaki_checksum_result result = {{0}, 0};
    adler32_state state;

    (void)key;
    (void)length;
    adler32_init(&state);
    result.errcode = tsubaki_hash_file(path, &state, &adler32_ops,
                                       result.result, sizeof result.result);
    return result;
}
