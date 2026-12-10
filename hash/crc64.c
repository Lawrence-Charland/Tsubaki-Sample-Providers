/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: CRC-64/XZ (ECMA-182, reflected), 8 bytes of
 * output. Not a cryptographic digest. */

#include "crc_core.h"
#include "provider_abi.h"
#include "provider_common.h"

static void update_adapter(void *v, const uint8_t *data, size_t len)
{
    crc_update((crc_state *)v, data, len);
}

static void final_adapter(void *v, uint8_t *out, size_t *len)
{
    crc_final((const crc_state *)v, out, len);
}

static const tsubaki_hash_ops ops = {update_adapter, final_adapter};

const int tsubaki_abi_version = TSUBAKI_ABI_VERSION;

const char *const tsubaki_provider_name = "crc64";

const char *const tsubaki_algo_info =
    "Digest:     8 bytes\nKey:        none\nNote:       CRC-64/XZ (ECMA-182 polynomial, reflected), the checksum the xz\n            container uses. Not a cryptographic digest.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers.";

const bool tsubaki_is_keyed = false;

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
    crc_state state;

    (void)key;
    (void)length;
    crc_init(&state, crc_find_params("xz"));
    result.errcode = tsubaki_hash_file(path, &state, &ops, result.result,
                                       sizeof result.result);
    return result;
}
