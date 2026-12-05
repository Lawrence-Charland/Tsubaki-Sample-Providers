/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: HMAC-SHA-512/224 (keyed, 28-byte digest). Any
 * non-empty key is accepted; HMAC hashes an over-long key instead of
 * rejecting it. */

#include "hmac_sha512.h"
#include "provider_abi.h"
#include "provider_common.h"

static void update_adapter(void *v, const uint8_t *data, size_t len)
{
    hmac_sha512_update((hmac_sha512_state *)v, data, len);
}

static void final_adapter(void *v, uint8_t *out, size_t *out_len)
{
    hmac_sha512_final((const hmac_sha512_state *)v, out, 28);
    *out_len = 28;
}

static const tsubaki_hash_ops ops = {update_adapter, final_adapter};

const char *tsubaki_provider_name(void)
{
    return "hmac_sha512_224";
}

const char *tsubaki_algo_info(void)
{
    return "Digest:     28 bytes\n"
           "Key:        any length\n"
           "Note:       HMAC-SHA-512/224 (FIPS 180-4, RFC 2104). A 224-bit tag from the\n"
           "            SHA-512 core.\n"
           "            Part of tsubaki-providers:\n"
           "            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers.";
}

bool tsubaki_is_keyed(void)
{
    return true;
}

bool tsubaki_check_key(const char *key, size_t length)
{
    return key != NULL && length != 0;
}

struct tsubaki_checksum_result tsubaki_checksum_file(const char *path,
                                                     const char *key,
                                                     size_t length)
{
    struct tsubaki_checksum_result result = {{0}, 0};
    hmac_sha512_state state;

    hmac_sha512_init(&state, (const uint8_t *)(key != NULL ? key : ""),
                     length, sha512_iv_224, 28);
    result.errcode = tsubaki_hash_file(path, &state, &ops, result.result,
                                       sizeof result.result);
    return result;
}
