/* SPDX-License-Identifier: GPL-2.0-only */

/* The body shared by KT128 and KT256. Expects KT_RATE, KT_CV_LEN,
 * KT_OUT_LEN, KT_NAME and KT_INFO before the include. */

#include "kangarootwelve.h"
#include "provider_abi.h"
#include "provider_common.h"

#include <stdlib.h>
#include <string.h>

static uint8_t *customization;
static size_t customization_len;

static void update_adapter(void *v, const uint8_t *data, size_t len)
{
    kt_update((kt_state *)v, data, len);
}

static void final_adapter(void *v, uint8_t *out, size_t *len)
{
    kt_final((kt_state *)v, out, len);
}

static const tsubaki_hash_ops ops = {update_adapter, final_adapter};

static const char arg_script[] =
    "{\n"
    "    entry_name = custom;\n"
    "    entry_type = option;\n"
    "    long_name = custom;\n"
    "    max_value_count = 1;\n"
    "    explanations = customization string;\n"
    "}\n";

const char *tsubaki_provider_name(void)
{
    return KT_NAME;
}

const char *tsubaki_algo_info(void)
{
    return KT_INFO;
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
    uint8_t *copy = NULL;
    size_t len;

    if (tsubaki_args_count(&args, 0) > 1)
        return KT_NAME ": --custom takes a single string.";

    custom = tsubaki_args_at(&args, 0);
    len = strlen(custom);
    if (len != 0)
    {
        copy = malloc(len);
        if (copy == NULL)
            return KT_NAME ": not enough memory to keep the "
                   "customization string.";
        memcpy(copy, custom, len);
    }
    free(customization);
    customization = copy;
    customization_len = len;
    return "";
}

struct tsubaki_checksum_result tsubaki_checksum_file(const char *path,
                                                     const char *key,
                                                     size_t length)
{
    struct tsubaki_checksum_result result = {{0}, 0};
    kt_state state;

    (void)key;
    (void)length;
    kt_init(&state, KT_RATE, KT_OUT_LEN, KT_CV_LEN, customization,
            customization_len);
    result.errcode = tsubaki_hash_file(path, &state, &ops, result.result,
                                       sizeof result.result);
    return result;
}
