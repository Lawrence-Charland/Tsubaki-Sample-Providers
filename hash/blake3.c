/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: BLAKE3 (unkeyed, 32-byte digest). */

#include "blake3_core.h"
#include "provider_abi.h"
#include "provider_common.h"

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

const char *tsubaki_provider_name(void)
{
    return "blake3";
}

const char *tsubaki_algo_info(void)
{
    return "Digest:     32 bytes\nKey:        none\nNote:       BLAKE3 (RFC draft). A tree hash instead of Merkle-Damgard; very\n            fast and parallel by construction. This is the unkeyed mode.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers.";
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
    b3_hasher state;

    (void)key;
    (void)length;
    b3_init(&state, NULL);
    result.errcode = tsubaki_hash_file(path, &state, &ops, result.result,
                                       sizeof result.result);
    return result;
}
