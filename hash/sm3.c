/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: SM3 (GB/T 32905-2016, unkeyed, 256-bit digest). */

#include "provider_abi.h"
#include "provider_common.h"
#include "sm3_core.h"

static void update_adapter(void *v, const uint8_t *data, size_t len)
{
    sm3_update((sm3_state *)v, data, len);
}

static void final_adapter(void *v, uint8_t *out, size_t *len)
{
    sm3_final((const sm3_state *)v, out);
    *len = SM3_DIGEST_LEN;
}

static const tsubaki_hash_ops ops = {update_adapter, final_adapter};

const char *tsubaki_provider_name(void)
{
    return "sm3";
}

const char *tsubaki_algo_info(void)
{
    return "Digest:     32 bytes\n"
           "Key:        none\n"
           "Note:       SM3 (GB/T 32905-2016). The Chinese national hash, required by many\n"
           "            domestic systems.\n"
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
    sm3_state state;

    (void)key;
    (void)length;
    sm3_init(&state);
    result.errcode = tsubaki_hash_file(path, &state, &ops, result.result,
                                       sizeof result.result);
    return result;
}
