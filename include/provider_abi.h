/* SPDX-License-Identifier: GPL-2.0-only */

/* C spelling of the provider contract in dynamic_provider_header.hpp. The
 * types and their order must stay byte-for-byte identical to that header,
 * because tsubaki is built against it and loads these modules with dlopen.
 * Nothing here is allowed to depend on a C++ standard library. */

#ifndef TSUBAKI_PROVIDER_ABI_H
#define TSUBAKI_PROVIDER_ABI_H

#include <stdbool.h>
#include <stddef.h>

/* The contract symbols are the only ones a module must export. Everything
 * else in the module is linked with hidden visibility, so a shared object
 * carries no plumbing. */
#if defined(_WIN32)
#define TSUBAKI_EXPORT __declspec(dllexport)
#elif defined(__GNUC__)
#define TSUBAKI_EXPORT __attribute__((visibility("default")))
#else
#define TSUBAKI_EXPORT
#endif

/* 256 hex characters, twice the widest digest built here, plus the
 * terminating NUL that lets tsubaki read the result as a C string. */
#define TSUBAKI_MAX_RESULT_LENGTH 257

struct tsubaki_checksum_result
{
    char result[TSUBAKI_MAX_RESULT_LENGTH];
    int errcode;
};

/* One entry of tsubaki_arg_definition(): `contentc` values in `contentv`,
 * each NUL terminated. Both belong to tsubaki and live only for the call. */
struct tsubaki_pass_content
{
    size_t contentc;
    const char **contentv;
};

/* The revision these declarations belong to, separate from the version of the
 * program that loads them. A module has to export it; loading one that speaks
 * another revision is not protected. */
#define TSUBAKI_ABI_VERSION 3

/* The five constants below are data, not calls: a module defines each one
 * with a single initializer, and nothing else may happen there. */
TSUBAKI_EXPORT extern const int tsubaki_abi_version;
TSUBAKI_EXPORT extern const char *const tsubaki_provider_name;

/* Optional: a module may omit this symbol entirely. */
TSUBAKI_EXPORT extern const char *const tsubaki_algo_info;

/* Optional. A missing symbol means unkeyed, exactly like false. */
TSUBAKI_EXPORT extern const bool tsubaki_is_keyed;

/* Required when tsubaki_is_keyed is true. */
TSUBAKI_EXPORT bool tsubaki_check_key(const char *key, size_t length);

TSUBAKI_EXPORT struct tsubaki_checksum_result
    tsubaki_checksum_file(const char *path, const char *key, size_t length);

/* Optional, but the argument symbols stand or fall together. */
TSUBAKI_EXPORT extern const bool tsubaki_need_more_args;
TSUBAKI_EXPORT extern const char *const tsubaki_arg_definition;
TSUBAKI_EXPORT const char *tsubaki_take_args(struct tsubaki_pass_content *content,
                                             size_t cnt);

#endif
