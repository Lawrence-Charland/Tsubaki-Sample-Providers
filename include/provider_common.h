/* SPDX-License-Identifier: GPL-2.0-only */

/* Plumbing shared by every C provider: the file loop, the hex encoding, the
 * key decoding and the extra-argument helpers. The hash cores stay in their
 * own translation units. */

#ifndef TSUBAKI_PROVIDER_COMMON_H
#define TSUBAKI_PROVIDER_COMMON_H

#include "provider_abi.h"

#include <stddef.h>
#include <stdint.h>

/* A core that hashes bytes. The caller owns `state` and primes it before the
 * first byte arrives; `final` writes the digest and sets its length, which is
 * why a provider with a runtime output size needs no separate entry point. */
typedef struct tsubaki_hash_ops
{
    void (*update)(void *state, const uint8_t *data, size_t len);
    void (*final)(void *state, uint8_t *out, size_t *out_len);
} tsubaki_hash_ops;

/* Streams the file into `state`, then writes the lower-case hex digest into
 * `hex`. Returns 0 on success or an errno value; `hex` is untouched on
 * failure. */
int tsubaki_hash_file(const char *path, void *state,
                      const tsubaki_hash_ops *ops, char *hex, size_t hex_cap);

/* Writes 2 * len hex characters plus a NUL. `out` must have room for all. */
void tsubaki_hex(const uint8_t *data, size_t len, char *out);

/* The entries a provider declared, in script order. */
typedef struct tsubaki_args
{
    const struct tsubaki_pass_content *content;
    size_t count;
} tsubaki_args;

/* Empty when the entry matched nothing. */
const char *tsubaki_args_at(const tsubaki_args *args, size_t index);
size_t tsubaki_args_count(const tsubaki_args *args, size_t index);

/* A decimal count inside [lo, hi]. A leading '+', a space or any non-digit is
 * refused, so a typo cannot turn into a different digest. */
bool tsubaki_parse_size(const char *text, size_t lo, size_t hi, size_t *out);

/* Key decoding: hex text and raw bytes, exactly as hex_key.hpp does it. */
int tsubaki_hex_value(char c);
bool tsubaki_parse_hex(const char *key, size_t key_len, uint8_t *out,
                       size_t out_len);
bool tsubaki_decode_key_bytes(const char *key, size_t key_len, uint8_t *out,
                              size_t out_len);
bool tsubaki_decode_key_variable(const char *key, size_t key_len, uint8_t *out,
                                 size_t *out_len);

#endif
