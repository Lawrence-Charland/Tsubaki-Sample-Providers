/* SPDX-License-Identifier: GPL-2.0-only */

/* The body shared by the ten fixed-parameter sponge modules. Expects these
 * macros before the include:
 *   SPONGE_RATE, SPONGE_OUT_LEN, SPONGE_DOMAIN, SPONGE_ROUNDS,
 *   SPONGE_NAME (a string literal), SPONGE_INFO (a string literal). */

#include "keccak_core.h"
#include "provider_abi.h"
#include "provider_common.h"

static void update_adapter(void *v, const uint8_t *data, size_t len)
{
    keccak_update((keccak_sponge *)v, data, len);
}

static void final_adapter(void *v, uint8_t *out, size_t *out_len)
{
    keccak_final((const keccak_sponge *)v, out, SPONGE_OUT_LEN);
    *out_len = SPONGE_OUT_LEN;
}

static const tsubaki_hash_ops ops = {update_adapter, final_adapter};

const int tsubaki_abi_version = TSUBAKI_ABI_VERSION;

const char *const tsubaki_provider_name = SPONGE_NAME;

const char *const tsubaki_algo_info = SPONGE_INFO;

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
    keccak_sponge state;

    (void)key;
    (void)length;
    keccak_init(&state, SPONGE_RATE, SPONGE_DOMAIN, SPONGE_ROUNDS);
    result.errcode = tsubaki_hash_file(path, &state, &ops, result.result,
                                       sizeof result.result);
    return result;
}
