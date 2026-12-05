/* SPDX-License-Identifier: GPL-2.0-only */

/* The body shared by blake2b, blake2s, blake2b_mac and blake2s_mac. Expects
 * B2_IS64, B2_NAME, B2_INFO, B2_KEYED (0 or 1) and B2_DEFAULT_OUT before the
 * include. */

#include "blake2_core.h"
#include "provider_abi.h"
#include "provider_common.h"

#include <errno.h>
#include <string.h>

#define B2_STR_(x) #x
#define B2_STR(x) B2_STR_(x)

static size_t out_len = B2_DEFAULT_OUT;
static uint8_t salt[16];
static uint8_t personal[16];

static void update_adapter(void *v, const uint8_t *data, size_t len)
{
    blake2_update((blake2_state *)v, data, len);
}

static void final_adapter(void *v, uint8_t *out, size_t *len)
{
    const blake2_state *s = (const blake2_state *)v;
    blake2_final(s, out);
    *len = s->out_len;
}

static const tsubaki_hash_ops ops = {update_adapter, final_adapter};

static const char arg_script[] =
    "{\n"
    "    entry_name = length;\n"
    "    entry_type = option;\n"
    "    long_name = length;\n"
    "    max_value_count = 1;\n"
    "    explanations = digest length in bytes, 1 to " B2_STR(B2_MAX_OUT) ";\n"
    "}\n"
    "{\n"
    "    entry_name = salt;\n"
    "    entry_type = option;\n"
    "    long_name = salt;\n"
    "    max_value_count = 1;\n"
    "    explanations = 16-byte salt as 32 hex characters;\n"
    "}\n"
    "{\n"
    "    entry_name = personal;\n"
    "    entry_type = option;\n"
    "    long_name = personal;\n"
    "    max_value_count = 1;\n"
    "    explanations = 16-byte personalization string as 32 hex characters;\n"
    "}\n";

static const char usage_error[] =
    B2_NAME ": --length takes a byte count from 1 to " B2_STR(B2_MAX_OUT) "; --salt and "
    "--personal take exactly 32 hex characters (16 bytes).";

const char *tsubaki_provider_name(void)
{
    return B2_NAME;
}

const char *tsubaki_algo_info(void)
{
    return B2_INFO;
}

bool tsubaki_is_keyed(void)
{
    return B2_KEYED;
}

bool tsubaki_check_key(const char *key, size_t length)
{
    if (!B2_KEYED)
        return true;
    return key != NULL && length != 0 &&
           length <= blake2_max_out(B2_IS64);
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
    const char *text;

    if (tsubaki_args_count(&args, 0) > 1 ||
        tsubaki_args_count(&args, 1) > 1 ||
        tsubaki_args_count(&args, 2) > 1)
        return usage_error;

    text = tsubaki_args_at(&args, 0);
    if (text[0] != '\0')
    {
        size_t parsed;
        if (!tsubaki_parse_size(text, 1, B2_MAX_OUT, &parsed))
            return usage_error;
        out_len = parsed;
    }

    text = tsubaki_args_at(&args, 1);
    if (text[0] != '\0' &&
        !tsubaki_parse_hex(text, strlen(text), salt, sizeof salt))
        return usage_error;

    text = tsubaki_args_at(&args, 2);
    if (text[0] != '\0' &&
        !tsubaki_parse_hex(text, strlen(text), personal, sizeof personal))
        return usage_error;

    return "";
}

struct tsubaki_checksum_result tsubaki_checksum_file(const char *path,
                                                     const char *key,
                                                     size_t length)
{
    struct tsubaki_checksum_result result = {{0}, 0};
    blake2_state state;

    if (B2_KEYED)
    {
        if (key == NULL || length == 0 ||
            length > blake2_max_out(B2_IS64))
        {
            result.errcode = EINVAL;
            return result;
        }
        blake2_init(&state, B2_IS64, out_len, salt, personal,
                    (const uint8_t *)key, length);
    }
    else
    {
        blake2_init(&state, B2_IS64, out_len, salt, personal, NULL, 0);
    }
    result.errcode = tsubaki_hash_file(path, &state, &ops, result.result,
                                       sizeof result.result);
    return result;
}
