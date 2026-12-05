/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: the CRC-32 family. One module and eight parameter
 * sets; --variant picks the set. Not a cryptographic digest. */

#include "crc_core.h"
#include "provider_abi.h"
#include "provider_common.h"

#include <string.h>

static const crc_params *selected = NULL;

static void update_adapter(void *v, const uint8_t *data, size_t len)
{
    crc_update((crc_state *)v, data, len);
}

static void final_adapter(void *v, uint8_t *out, size_t *len)
{
    crc_final((const crc_state *)v, out, len);
}

static const tsubaki_hash_ops ops = {update_adapter, final_adapter};

static const char arg_script[] =
    "{\n"
    "    entry_name = variant;\n"
    "    entry_type = option;\n"
    "    long_name = variant;\n"
    "    max_value_count = 1;\n"
    "    explanations = CRC-32 parameter set, ieee by default;\n"
    "}\n";

static const char usage_error[] =
    "crc32: --variant takes one of ieee, castagnoli, bzip2, mpeg2, posix, "
    "jamcrc, xfer or autosar.";

const char *tsubaki_provider_name(void)
{
    return "crc32";
}

const char *tsubaki_algo_info(void)
{
    return "Digest:     4 bytes\nKey:        none\nNote:       CRC-32, the zlib, PKZIP and Ethernet checksum, in eight\n            catalogue parameter sets: ieee (default), castagnoli (the\n            CRC-32C of ext4, btrfs and iSCSI), bzip2, mpeg2, posix,\n            jamcrc, xfer and autosar. Pick one with --variant, and\n            record it with -r--variant=NAME so verify reads the same\n            listing back. Not a cryptographic digest.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers.";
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

bool tsubaki_need_more_args(void)
{
    return true;
}

const char *tsubaki_arg_definition(void)
{
    return arg_script;
}

const char *tsubaki_take_args(struct tsubaki_pass_content *content, size_t cnt)
{
    const tsubaki_args args = {content, cnt};
    const char *name;
    const crc_params *parsed;

    if (tsubaki_args_count(&args, 0) > 1)
        return usage_error;

    parsed = crc_default_params();
    name = tsubaki_args_at(&args, 0);
    if (name[0] != '\0')
    {
        parsed = crc_find_params(name);
        if (parsed == NULL)
            return usage_error;
    }
    selected = parsed;
    return "";
}

struct tsubaki_checksum_result tsubaki_checksum_file(const char *path,
                                                     const char *key,
                                                     size_t length)
{
    struct tsubaki_checksum_result result = {{0}, 0};
    crc_state state;

    (void)key;
    (void)length;
    crc_init(&state, selected != NULL ? selected : crc_default_params());
    result.errcode = tsubaki_hash_file(path, &state, &ops, result.result,
                                       sizeof result.result);
    return result;
}
