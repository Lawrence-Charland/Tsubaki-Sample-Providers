/* SPDX-License-Identifier: GPL-2.0-only */

/* The body shared by hmac_blake2b and hmac_blake2s. Expects B2_IS64, B2_NAME
 * and B2_INFO before the include. */

#include "hmac_blake2.h"
#include "provider_abi.h"
#include "provider_common.h"

static void update_adapter(void *v, const uint8_t *data, size_t len)
{
    hmac_blake2_update((hmac_blake2_state *)v, data, len);
}

static void final_adapter(void *v, uint8_t *out, size_t *len)
{
    const hmac_blake2_state *s = (const hmac_blake2_state *)v;
    hmac_blake2_final(s, out);
    *len = B2_IS64 ? 64 : 32;
}

static const tsubaki_hash_ops ops = {update_adapter, final_adapter};

const int tsubaki_abi_version = TSUBAKI_ABI_VERSION;

const char *const tsubaki_provider_name = B2_NAME;

const char *const tsubaki_algo_info = B2_INFO;

const bool tsubaki_is_keyed = true;

bool tsubaki_check_key(const char *key, size_t length)
{
    return key != NULL && length != 0;
}

struct tsubaki_checksum_result tsubaki_checksum_file(const char *path,
                                                     const char *key,
                                                     size_t length)
{
    struct tsubaki_checksum_result result = {{0}, 0};
    hmac_blake2_state state;

    hmac_blake2_init(&state, B2_IS64, (const uint8_t *)(key != NULL ? key : ""),
                     length);
    result.errcode = tsubaki_hash_file(path, &state, &ops, result.result,
                                       sizeof result.result);
    return result;
}
