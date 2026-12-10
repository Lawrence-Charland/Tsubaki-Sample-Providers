/* SPDX-License-Identifier: GPL-2.0-only */

/* The body shared by the five CMAC modules. Expects CMAC_NAME, CMAC_INFO,
 * CMAC_CTX, CMAC_INIT, CMAC_ENCRYPT, CMAC_KEY_VARIABLE (0 or 1) and, when
 * fixed, CMAC_KEY_LEN before the include. */

#include "cmac_core.h"
#include "provider_abi.h"
#include "provider_common.h"

#include <errno.h>

typedef struct cmac_provider_state
{
    CMAC_CTX cipher;
    cmac_state cmac;
} cmac_provider_state;

static void update_adapter(void *v, const uint8_t *data, size_t len)
{
    cmac_update(&((cmac_provider_state *)v)->cmac, data, len);
}

static void final_adapter(void *v, uint8_t *out, size_t *len)
{
    cmac_final(&((cmac_provider_state *)v)->cmac, out);
    *len = CMAC_BLOCK_LEN;
}

static const tsubaki_hash_ops ops = {update_adapter, final_adapter};

static bool decode_key(const char *key, size_t length, uint8_t *out,
                       size_t *out_len)
{
#if CMAC_KEY_VARIABLE
    return tsubaki_decode_key_variable(key, length, out, out_len);
#else
    if (!tsubaki_decode_key_bytes(key, length, out, CMAC_KEY_LEN))
        return false;
    *out_len = CMAC_KEY_LEN;
    return true;
#endif
}

const int tsubaki_abi_version = TSUBAKI_ABI_VERSION;

const char *const tsubaki_provider_name = CMAC_NAME;

const char *const tsubaki_algo_info = CMAC_INFO;

const bool tsubaki_is_keyed = true;

bool tsubaki_check_key(const char *key, size_t length)
{
    uint8_t decoded[32];
    size_t decoded_len = 0;
    return decode_key(key, length, decoded, &decoded_len);
}

struct tsubaki_checksum_result tsubaki_checksum_file(const char *path,
                                                     const char *key,
                                                     size_t length)
{
    struct tsubaki_checksum_result result = {{0}, 0};
    uint8_t key_bytes[32];
    size_t key_len = 0;
    cmac_provider_state state;

    if (!decode_key(key, length, key_bytes, &key_len))
    {
        result.errcode = EINVAL;
        return result;
    }
    CMAC_INIT(&state.cipher, key_bytes, key_len);
    cmac_init(&state.cmac, &state.cipher, CMAC_ENCRYPT);
    result.errcode = tsubaki_hash_file(path, &state, &ops, result.result,
                                       sizeof result.result);
    return result;
}
