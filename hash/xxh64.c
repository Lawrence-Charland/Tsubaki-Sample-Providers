/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: XXH64 with seed 0, the fast checksum zstd and lz4
 * frame formats build on. Eight bytes of output, 16 hex characters. */

#include "provider_abi.h"
#include "provider_common.h"

#include <stdint.h>
#include <string.h>

#define XXH_PRIME1 0x9E3779B185EBCA87ull
#define XXH_PRIME2 0xC2B2AE3D27D4EB4Full
#define XXH_PRIME3 0x165667B19E3779F9ull
#define XXH_PRIME4 0x85EBCA77C2B2AE63ull
#define XXH_PRIME5 0x27D4EB2F165667C5ull

typedef struct xxh64_state
{
    uint64_t v1;
    uint64_t v2;
    uint64_t v3;
    uint64_t v4;
    uint64_t total;
    uint8_t buffer[32];
    size_t buffer_len;
} xxh64_state;

static uint64_t rotate_left(uint64_t x, unsigned n)
{
    return (x << n) | (x >> (64 - n));
}

static uint64_t read64(const uint8_t *p)
{
    uint64_t value = 0;
    unsigned i;
    for (i = 0; i < 8; ++i)
        value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static uint32_t read32(const uint8_t *p)
{
    uint32_t value = 0;
    unsigned i;
    for (i = 0; i < 4; ++i)
        value |= (uint32_t)p[i] << (8 * i);
    return value;
}

static uint64_t round64(uint64_t acc, uint64_t input)
{
    acc += input * XXH_PRIME2;
    acc = rotate_left(acc, 31);
    return acc * XXH_PRIME1;
}

static uint64_t merge_round(uint64_t acc, uint64_t value)
{
    acc ^= round64(0, value);
    return acc * XXH_PRIME1 + XXH_PRIME4;
}

static void xxh64_init(xxh64_state *s)
{
    s->v1 = XXH_PRIME1 + XXH_PRIME2;
    s->v2 = XXH_PRIME2;
    s->v3 = 0;
    s->v4 = 0 - XXH_PRIME1;
    s->total = 0;
    s->buffer_len = 0;
}

static void consume(xxh64_state *s, const uint8_t *block)
{
    s->v1 = round64(s->v1, read64(block));
    s->v2 = round64(s->v2, read64(block + 8));
    s->v3 = round64(s->v3, read64(block + 16));
    s->v4 = round64(s->v4, read64(block + 24));
}

static void xxh64_update(void *v, const uint8_t *input, size_t input_len)
{
    xxh64_state *s = (xxh64_state *)v;

    if (input_len == 0)
        return;
    s->total += input_len;

    if (s->buffer_len > 0)
    {
        const size_t space = 32 - s->buffer_len;
        const size_t take = input_len < space ? input_len : space;
        memcpy(s->buffer + s->buffer_len, input, take);
        s->buffer_len += take;
        input += take;
        input_len -= take;
        if (s->buffer_len == 32)
        {
            consume(s, s->buffer);
            s->buffer_len = 0;
        }
    }
    while (input_len >= 32)
    {
        consume(s, input);
        input += 32;
        input_len -= 32;
    }
    if (input_len > 0)
    {
        memcpy(s->buffer, input, input_len);
        s->buffer_len = input_len;
    }
}

static void xxh64_final(void *v, uint8_t *out, size_t *out_len)
{
    xxh64_state *s = (xxh64_state *)v;
    uint64_t h;
    const uint8_t *p = s->buffer;
    size_t left = s->buffer_len;
    unsigned i;

    if (s->total >= 32)
    {
        h = rotate_left(s->v1, 1) + rotate_left(s->v2, 7) +
            rotate_left(s->v3, 12) + rotate_left(s->v4, 18);
        h = merge_round(h, s->v1);
        h = merge_round(h, s->v2);
        h = merge_round(h, s->v3);
        h = merge_round(h, s->v4);
    }
    else
    {
        h = XXH_PRIME5;
    }
    h += s->total;

    while (left >= 8)
    {
        h ^= round64(0, read64(p));
        h = rotate_left(h, 27) * XXH_PRIME1 + XXH_PRIME4;
        p += 8;
        left -= 8;
    }
    if (left >= 4)
    {
        h ^= (uint64_t)read32(p) * XXH_PRIME1;
        h = rotate_left(h, 23) * XXH_PRIME2 + XXH_PRIME3;
        p += 4;
        left -= 4;
    }
    while (left > 0)
    {
        h ^= (uint64_t)(*p) * XXH_PRIME5;
        h = rotate_left(h, 11) * XXH_PRIME1;
        ++p;
        --left;
    }

    h ^= h >> 33;
    h *= XXH_PRIME2;
    h ^= h >> 29;
    h *= XXH_PRIME3;
    h ^= h >> 32;

    for (i = 0; i < 8; ++i)
        out[i] = (uint8_t)(h >> (8 * (7 - i)));
    *out_len = 8;
}

static const tsubaki_hash_ops xxh64_ops = {xxh64_update, xxh64_final};

const char *tsubaki_provider_name(void)
{
    return "xxh64";
}

const char *tsubaki_algo_info(void)
{
    return "Digest:     8 bytes\n"
           "Key:        none\n"
           "Note:       XXH64 with seed 0 (xxHash), the checksum zstd and lz4 frame formats\n"
           "            use. Not a cryptographic digest.\n"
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
    xxh64_state state;

    (void)key;
    (void)length;
    xxh64_init(&state);
    result.errcode = tsubaki_hash_file(path, &state, &xxh64_ops,
                                       result.result, sizeof result.result);
    return result;
}
