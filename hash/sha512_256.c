/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: SHA-512/256 (FIPS 180-4), 32-byte digest. */

#include "provider_abi.h"
#include "provider_common.h"
#include "sha512_core.h"

static void update_adapter(void *v, const uint8_t *data, size_t len)
{
    sha512_update((sha512_state *)v, data, len);
}

static void final_adapter(void *v, uint8_t *out, size_t *out_len)
{
    sha512_final((const sha512_state *)v, out, 32);
    *out_len = 32;
}

static const tsubaki_hash_ops ops = {update_adapter, final_adapter};

const char *tsubaki_provider_name(void)
{
    return "sha512_256";
}

const char *tsubaki_algo_info(void)
{
    return "Digest:     32 bytes\n"
           "Key:        none\n"
           "Note:       SHA-512/256 (FIPS 180-4). SHA-512 truncated to 256 bits, with its\n"
           "            own initial value.\n"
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
    sha512_state state;

    (void)key;
    (void)length;
    sha512_init(&state, sha512_iv_256);
    result.errcode = tsubaki_hash_file(path, &state, &ops, result.result,
                                       sizeof result.result);
    return result;
}
