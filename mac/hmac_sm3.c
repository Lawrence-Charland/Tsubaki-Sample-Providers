/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: HMAC-SM3 (keyed, 32-byte digest). */

#include "hmac_sm3.h"
#include "provider_abi.h"
#include "provider_common.h"

static void update_adapter(void *v, const uint8_t *data, size_t len)
{
    hmac_sm3_update((hmac_sm3_state *)v, data, len);
}

static void final_adapter(void *v, uint8_t *out, size_t *len)
{
    hmac_sm3_final((const hmac_sm3_state *)v, out);
    *len = SM3_DIGEST_LEN;
}

static const tsubaki_hash_ops ops = {update_adapter, final_adapter};

const int tsubaki_abi_version = TSUBAKI_ABI_VERSION;

const char *const tsubaki_provider_name = "hmac_sm3";

const char *const tsubaki_algo_info =
    "Digest:     32 bytes\nKey:        any length\nNote:       HMAC-SM3 (GB/T 32905-2016, RFC 2104). The Chinese standard hash\n            under HMAC.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers.";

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
    hmac_sm3_state state;

    hmac_sm3_init(&state, (const uint8_t *)(key != NULL ? key : ""), length);
    result.errcode = tsubaki_hash_file(path, &state, &ops, result.result,
                                       sizeof result.result);
    return result;
}
