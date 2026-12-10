/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: BLAKE3 keyed mode (32-byte digest). The key is
 * 32 raw bytes or their 64 hex characters. */

#include "blake3_core.h"
#include "provider_abi.h"
#include "provider_common.h"

#include <errno.h>

static void update_adapter(void *v, const uint8_t *data, size_t len)
{
    b3_update((b3_hasher *)v, data, len);
}

static void final_adapter(void *v, uint8_t *out, size_t *len)
{
    b3_final((const b3_hasher *)v, out);
    *len = B3_DIGEST_LEN;
}

static const tsubaki_hash_ops ops = {update_adapter, final_adapter};

const int tsubaki_abi_version = TSUBAKI_ABI_VERSION;

const char *const tsubaki_provider_name = "blake3_keyed";

const char *const tsubaki_algo_info =
    "Digest:     32 bytes\nKey:        64 hex chars or 32 raw bytes\nNote:       BLAKE3 keyed mode. The 32-byte key is the first four words of the\n            key schedule; pass it as 64 hex characters or as 32 raw bytes.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers.";

const bool tsubaki_is_keyed = true;

bool tsubaki_check_key(const char *key, size_t length)
{
    uint8_t decoded[32];
    return tsubaki_decode_key_bytes(key, length, decoded, sizeof decoded);
}

struct tsubaki_checksum_result tsubaki_checksum_file(const char *path,
                                                     const char *key,
                                                     size_t length)
{
    struct tsubaki_checksum_result result = {{0}, 0};
    uint8_t decoded[32];
    b3_hasher state;

    if (!tsubaki_decode_key_bytes(key, length, decoded, sizeof decoded))
    {
        result.errcode = EINVAL;
        return result;
    }
    b3_init_keyed(&state, decoded);
    result.errcode = tsubaki_hash_file(path, &state, &ops, result.result,
                                       sizeof result.result);
    return result;
}
