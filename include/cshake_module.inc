/* SPDX-License-Identifier: GPL-2.0-only */

/* The body shared by cSHAKE128 and cSHAKE256. Expects CSHAKE_RATE,
 * CSHAKE_NAME and CSHAKE_INFO before the include. */

#include "cshake_core.h"
#include "provider_abi.h"
#include "provider_common.h"

#include <stdlib.h>
#include <string.h>

static uint8_t *customization;
static size_t customization_len;
static size_t out_len = CSHAKE_DEFAULT_OUT;

static void update_adapter(void *v, const uint8_t *data, size_t len)
{
    cshake_update((cshake_state *)v, data, len);
}

static void final_adapter(void *v, uint8_t *out, size_t *len)
{
    const cshake_state *s = (const cshake_state *)v;
    cshake_final(s, out);
    *len = s->out_len;
}

static const tsubaki_hash_ops ops = {update_adapter, final_adapter};

static const char arg_script[] =
    "{\n"
    "    entry_name = custom;\n"
    "    entry_type = option;\n"
    "    long_name = custom;\n"
    "    max_value_count = 1;\n"
    "    explanations = customization string;\n"
    "}\n"
    "{\n"
    "    entry_name = length;\n"
    "    entry_type = option;\n"
    "    long_name = length;\n"
    "    max_value_count = 1;\n"
    "    explanations = output length in bytes, 1 to 128;\n"
    "}\n";

static const char usage_error[] = CSHAKE_NAME ": --custom takes a single "
    "string; --length takes a byte count from 1 to 128.";

const char *tsubaki_provider_name(void)
{
    return CSHAKE_NAME;
}

const char *tsubaki_algo_info(void)
{
    return CSHAKE_INFO;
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
    const char *custom;
    size_t len;
    uint8_t *copy = NULL;

    if (tsubaki_args_count(&args, 0) > 1 || tsubaki_args_count(&args, 1) > 1)
        return usage_error;

    custom = tsubaki_args_at(&args, 0);
    len = strlen(custom);
    if (len != 0)
    {
        copy = malloc(len);
        if (copy == NULL)
            return CSHAKE_NAME ": not enough memory to keep the "
                   "customization string.";
        memcpy(copy, custom, len);
    }
    free(customization);
    customization = copy;
    customization_len = len;

    {
        const char *text = tsubaki_args_at(&args, 1);
        if (text[0] != '\0')
        {
            size_t parsed;
            if (!tsubaki_parse_size(text, 1, 128, &parsed))
                return usage_error;
            out_len = parsed;
        }
    }
    return "";
}

struct tsubaki_checksum_result tsubaki_checksum_file(const char *path,
                                                     const char *key,
                                                     size_t length)
{
    struct tsubaki_checksum_result result = {{0}, 0};
    cshake_state state;
    int error;

    (void)key;
    (void)length;
    error = cshake_init(&state, CSHAKE_RATE, out_len, customization,
                        customization_len);
    if (error != 0)
    {
        result.errcode = error;
        return result;
    }
    result.errcode = tsubaki_hash_file(path, &state, &ops, result.result,
                                       sizeof result.result);
    return result;
}
