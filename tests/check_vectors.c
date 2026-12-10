/* SPDX-License-Identifier: GPL-2.0-only */

/* Vector check for the C providers. Every case loads the built module with
 * dlopen, feeds it the same tables the C++ test used, and compares the hex
 * that comes back. That exercises the ABI and the file loop as well as the
 * cores, which is what a module actually has to get right. */

#include "vectors.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#define DLOPEN(name) ((void *)LoadLibraryA(name))
#define DLSYM(handle, name) ((void *)GetProcAddress((HMODULE)(handle), name))
#define DLCLOSE(handle) FreeLibrary((HMODULE)(handle))
#define MODULE_SUFFIX ".dll"
#else
#include <dlfcn.h>
#define DLOPEN(name) dlopen(name, RTLD_NOW)
#define DLSYM(handle, name) dlsym(handle, name)
#define DLCLOSE(handle) dlclose(handle)
#define MODULE_SUFFIX ".so"
#endif

#define TSUBAKI_MAX_RESULT_LENGTH 257
/* The contract's revision, duplicated here on purpose: this file checks the
 * built modules as black boxes and does not include the contract header. */
#define TSUBAKI_ABI_VERSION 3

struct tsubaki_checksum_result
{
    char result[TSUBAKI_MAX_RESULT_LENGTH];
    int errcode;
};

struct tsubaki_pass_content
{
    size_t contentc;
    const char **contentv;
};

typedef struct tsubaki_checksum_result (*checksum_fn)(const char *, const char *,
                                                      size_t);
typedef const char *(*take_args_fn)(struct tsubaki_pass_content *, size_t);

static int failures;

static void *open_module(const char *name)
{
    char path[256];
    void *handle;
    const int *abi;
    snprintf(path, sizeof path, "./%s%s", name, MODULE_SUFFIX);
    handle = DLOPEN(path);
    if (handle == NULL)
    {
        ++failures;
        printf("FAIL load %s\n", path);
        return NULL;
    }
    abi = (const int *)DLSYM(handle, "tsubaki_abi_version");
    if (abi == NULL || *abi != TSUBAKI_ABI_VERSION)
    {
        ++failures;
        printf("FAIL %s ABI version %d\n", name, abi != NULL ? *abi : -1);
        DLCLOSE(handle);
        return NULL;
    }
    return handle;
}

static unsigned char *make_input(size_t len)
{
    unsigned char *data = malloc(len != 0 ? len : 1);
    size_t i;
    if (data == NULL)
        return NULL;
    for (i = 0; i < len; ++i)
        data[i] = (unsigned char)(i % 251);
    return data;
}

static int write_file(const char *path, const unsigned char *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL)
        return 0;
    if (len != 0 && fwrite(data, 1, len, f) != len)
    {
        fclose(f);
        return 0;
    }
    return fclose(f) == 0;
}

static void report(const char *name, size_t len, int chunked, const char *got,
                   const char *expected)
{
    (void)chunked;
    ++failures;
    printf("FAIL %s len=%zu\n  got %s\n  exp %s\n", name, len, got, expected);
}

/* Arguments are passed exactly as tsubaki would: one entry per script entry,
 * with contentc zero when the option was not given. */
static int apply_args(void *handle, const char *const *values, size_t count)
{
    const bool *need =
        (const bool *)DLSYM(handle, "tsubaki_need_more_args");
    take_args_fn take;
    struct tsubaki_pass_content content[3];
    const char *slots[3];
    size_t i;

    if (need == NULL || !*need)
        return 1;
    take = (take_args_fn)DLSYM(handle, "tsubaki_take_args");
    if (take == NULL)
    {
        ++failures;
        printf("FAIL missing tsubaki_take_args\n");
        return 0;
    }
    for (i = 0; i < count; ++i)
    {
        slots[i] = values != NULL ? values[i] : NULL;
        content[i].contentc = slots[i] != NULL ? 1 : 0;
        content[i].contentv = slots[i] != NULL ? &slots[i] : NULL;
    }
    {
        const char *message = take(content, count);
        if (message != NULL && message[0] != '\0')
        {
            ++failures;
            printf("FAIL arguments: %s\n", message);
            return 0;
        }
    }
    return 1;
}

static void run_table(const char *name, const char *const *args, size_t nargs,
                      const char *key, size_t key_len,
                      const struct test_vector *rows, size_t count)
{
    void *handle = open_module(name);
    checksum_fn checksum;
    const char *path = "tsubaki-vectors.tmp";
    size_t i;

    if (handle == NULL)
        return;
    checksum = (checksum_fn)DLSYM(handle, "tsubaki_checksum_file");
    if (checksum == NULL)
    {
        ++failures;
        printf("FAIL %s has no checksum entry\n", name);
        DLCLOSE(handle);
        return;
    }
    if (!apply_args(handle, args, nargs))
    {
        DLCLOSE(handle);
        return;
    }

    for (i = 0; i < count; ++i)
    {
        unsigned char *data = make_input(rows[i].input_len);
        struct tsubaki_checksum_result result;
        if (data == NULL || !write_file(path, data, rows[i].input_len))
        {
            ++failures;
            printf("FAIL %s could not stage the input\n", name);
            free(data);
            break;
        }
        memset(&result, 0, sizeof result);
        result = checksum(path, key, key_len);
        if (result.errcode != 0 || strcmp(result.result, rows[i].hex) != 0)
            report(name, rows[i].input_len, 0, result.result, rows[i].hex);
        free(data);
    }

    remove(path);
    DLCLOSE(handle);
}

static void run_bytes(const char *name, const char *const *args, size_t nargs,
                      const char *key, size_t key_len,
                      const unsigned char *data, size_t len,
                      const char *expected)
{
    void *handle = open_module(name);
    checksum_fn checksum;
    const char *path = "tsubaki-vectors.tmp";
    struct tsubaki_checksum_result result;

    if (handle == NULL)
        return;
    checksum = (checksum_fn)DLSYM(handle, "tsubaki_checksum_file");
    if (checksum == NULL)
    {
        ++failures;
        printf("FAIL %s has no checksum entry\n", name);
        DLCLOSE(handle);
        return;
    }
    if (!apply_args(handle, args, nargs))
    {
        DLCLOSE(handle);
        return;
    }
    if (!write_file(path, data, len))
    {
        ++failures;
        printf("FAIL %s could not stage the input\n", name);
        DLCLOSE(handle);
        return;
    }
    memset(&result, 0, sizeof result);
    result = checksum(path, key, key_len);
    if (result.errcode != 0 || strcmp(result.result, expected) != 0)
        report(name, len, 0, result.result, expected);
    remove(path);
    DLCLOSE(handle);
}

#define TABLE(module, args, nargs, key, keylen, rows)                         \
    run_table(module, args, nargs, key, keylen, rows,                         \
              sizeof(rows) / sizeof(rows[0]))
#define BYTES(module, args, nargs, key, keylen, data, len, expected)          \
    run_bytes(module, args, nargs, key, keylen, data, len, expected)

static const unsigned char blake3_test_key[32] = {
    'w', 'h', 'a', 't', 's', ' ', 't', 'h', 'e', ' ', 'E', 'l', 'v', 'i',
    's', 'h', ' ', 'w', 'o', 'r', 'd', ' ', 'f', 'o', 'r', ' ', 'f', 'r',
    'i', 'e', 'n', 'd'};

static const unsigned char sm4_test_key[16] = {
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10};

static const unsigned char block_test_key256[32] = {
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba,
    0x98, 0x76, 0x54, 0x32, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

static const unsigned char blake2_abc_key[3] = {'k', 'e', 'y'};

static const char *const no_args[1] = {NULL};
static const char *const variant_ieee[1] = {"ieee"};
static const char *const variant_castagnoli[1] = {"castagnoli"};
static const char *const variant_bzip2[1] = {"bzip2"};
static const char *const variant_mpeg2[1] = {"mpeg2"};
static const char *const variant_posix[1] = {"posix"};
static const char *const variant_jamcrc[1] = {"jamcrc"};
static const char *const variant_xfer[1] = {"xfer"};
static const char *const variant_autosar[1] = {"autosar"};
static const char *const blake2b_256_salted_args[3] = {
    "32", "000102030405060708090a0b0c0d0e0f",
    "74737562616b692070726f7669646572"};
static const char *const blake2b_mac_256_salted_args[3] = {
    "32", "000102030405060708090a0b0c0d0e0f",
    "74737562616b692070726f7669646572"};
static const char *const blake2s_mac_16_salted_args[3] = {
    "16", "000102030405060708090a0b0c0d0e0f",
    "74737562616b692070726f7669646572"};
static const char *const cshake_custom_args[2] = {"Email Signature", NULL};
static const char *const my_tag_args[1] = {"my tag"};

#include "vectors.inc"

int main(void)
{
    static const unsigned char abc[] = {'a', 'b', 'c'};
    static unsigned char long_key[200];
    static unsigned char max_key[64];
    size_t i;

    memset(long_key, 'k', sizeof long_key);
    memset(max_key, 'a', sizeof max_key);

    TABLE("blake3", no_args, 0, NULL, 0, vectors);
    TABLE("sm3", no_args, 0, NULL, 0, sm3_vectors);
    TABLE("sha512_256", no_args, 0, NULL, 0, sha512_256_vectors);
    TABLE("sha3_224", no_args, 0, NULL, 0, sha3_224_vectors);
    TABLE("sha3_384", no_args, 0, NULL, 0, sha3_384_vectors);
    TABLE("hmac_sm3", no_args, 0, hmac_key, sizeof hmac_key - 1,
          hmac_sm3_vectors);
    TABLE("keccak256", no_args, 0, NULL, 0, keccak256_vectors);
    TABLE("sha512_224", no_args, 0, NULL, 0, sha512_224_vectors);
    TABLE("hmac_sha512_256", no_args, 0, hmac_key, sizeof hmac_key - 1,
          hmac_sha512_256_vectors);
    TABLE("hmac_sha512_224", no_args, 0, hmac_key, sizeof hmac_key - 1,
          hmac_sha512_224_vectors);
    TABLE("hmac_blake2b", no_args, 0, hmac_key, sizeof hmac_key - 1,
          hmac_blake2b_vectors);
    TABLE("hmac_blake2s", no_args, 0, hmac_key, sizeof hmac_key - 1,
          hmac_blake2s_vectors);
    TABLE("keccak512", no_args, 0, NULL, 0, keccak512_vectors);
    TABLE("shake128_256", no_args, 0, NULL, 0, shake128_256_vectors);
    TABLE("shake256_512", no_args, 0, NULL, 0, shake256_512_vectors);
    TABLE("keccak224", no_args, 0, NULL, 0, keccak224_vectors);
    TABLE("keccak384", no_args, 0, NULL, 0, keccak384_vectors);
    TABLE("turboshake128_256", no_args, 0, NULL, 0,
          turboshake128_256_vectors);
    TABLE("turboshake256_512", no_args, 0, NULL, 0,
          turboshake256_512_vectors);
    TABLE("kt128", no_args, 0, NULL, 0, kt128_vectors);
    TABLE("kt256", no_args, 0, NULL, 0, kt256_vectors);
    TABLE("kmac128", no_args, 0, hmac_key, sizeof hmac_key - 1,
          kmac128_vectors);
    TABLE("kmac256", no_args, 0, hmac_key, sizeof hmac_key - 1,
          kmac256_vectors);
    TABLE("blake3_keyed", no_args, 0, (const char *)blake3_test_key,
          sizeof blake3_test_key, blake3_keyed_vectors);
    TABLE("ripemd160", no_args, 0, NULL, 0, ripemd160_vectors);
    TABLE("sm4_cmac", no_args, 0, (const char *)sm4_test_key,
          sizeof sm4_test_key, sm4_cmac_vectors);
    TABLE("aes_cmac", no_args, 0, (const char *)sm4_test_key,
          sizeof sm4_test_key, aes_cmac_vectors);
    TABLE("camellia_cmac", no_args, 0, (const char *)sm4_test_key,
          sizeof sm4_test_key, camellia_cmac_vectors);
    TABLE("aria_cmac", no_args, 0, (const char *)sm4_test_key,
          sizeof sm4_test_key, aria_cmac_vectors);
    TABLE("seed_cmac", no_args, 0, (const char *)sm4_test_key,
          sizeof sm4_test_key, seed_cmac_vectors);

    TABLE("crc32", no_args, 0, NULL, 0, crc32_ieee_vectors);
    TABLE("crc32", variant_ieee, 1, NULL, 0, crc32_ieee_vectors);
    TABLE("crc32", variant_castagnoli, 1, NULL, 0, crc32_castagnoli_vectors);
    TABLE("crc32", variant_bzip2, 1, NULL, 0, crc32_bzip2_vectors);
    TABLE("crc32", variant_mpeg2, 1, NULL, 0, crc32_mpeg2_vectors);
    TABLE("crc32", variant_posix, 1, NULL, 0, crc32_posix_vectors);
    TABLE("crc32", variant_jamcrc, 1, NULL, 0, crc32_jamcrc_vectors);
    TABLE("crc32", variant_xfer, 1, NULL, 0, crc32_xfer_vectors);
    TABLE("crc32", variant_autosar, 1, NULL, 0, crc32_autosar_vectors);
    TABLE("crc64", no_args, 0, NULL, 0, crc64_vectors);
    TABLE("adler32", no_args, 0, NULL, 0, adler32_vectors);
    TABLE("xxh64", no_args, 0, NULL, 0, xxh64_vectors);
    TABLE("blake2b", no_args, 0, NULL, 0, blake2b_vectors);
    TABLE("blake2s", no_args, 0, NULL, 0, blake2s_vectors);
    TABLE("blake2b", blake2b_256_salted_args, 3, NULL, 0,
          blake2b_256_salted_vectors);
    TABLE("blake2b_mac", no_args, 0, hmac_key, sizeof hmac_key - 1,
          blake2b_mac_vectors);
    TABLE("blake2s_mac", no_args, 0, hmac_key, sizeof hmac_key - 1,
          blake2s_mac_vectors);
    TABLE("blake2b_mac", blake2b_mac_256_salted_args, 3, hmac_key,
          sizeof hmac_key - 1, blake2b_mac_256_salted_vectors);
    TABLE("blake2s_mac", blake2s_mac_16_salted_args, 3, hmac_key,
          sizeof hmac_key - 1, blake2s_mac_16_salted_vectors);
    TABLE("cshake128", cshake_custom_args, 2, NULL, 0, cshake128_vectors);
    TABLE("cshake256", cshake_custom_args, 2, NULL, 0, cshake256_vectors);
    TABLE("kt128", my_tag_args, 1, NULL, 0, kt128_custom_vectors);
    TABLE("kt256", my_tag_args, 1, NULL, 0, kt256_custom_vectors);
    TABLE("kmac128", my_tag_args, 1, hmac_key, sizeof hmac_key - 1,
          kmac128_custom_vectors);

    BYTES("sm3", no_args, 0, NULL, 0, abc, sizeof abc,
          "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0");
    {
        static const char abcd16[] =
            "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd";
        BYTES("sm3", no_args, 0, NULL, 0, (const unsigned char *)abcd16,
              sizeof abcd16 - 1,
              "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732");
    }
    BYTES("hmac_sm3", no_args, 0, "key", 3, abc, sizeof abc,
          "28e63256e7c5a087b1f073265dc53092163f7b82729735d06f28f10af9d52393");
    BYTES("keccak256", no_args, 0, NULL, 0, abc, sizeof abc,
          "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
    BYTES("sha512_224", no_args, 0, NULL, 0, abc, sizeof abc,
          "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa");
    BYTES("hmac_sha512_256", no_args, 0, "key", 3, abc, sizeof abc,
          "f367b7ca80ab2cf85c23e58b73a8fd525a6fa2c66ff105804a2d4cf4df06e129");
    BYTES("hmac_sha512_224", no_args, 0, "key", 3, abc, sizeof abc,
          "28bc0433ef684ea9877c2f2437aa0ccfc2e8eb3a9b4c731606877b4f");
    BYTES("hmac_blake2b", no_args, 0, "key", 3, abc, sizeof abc,
          "05cc4815438d5cfe68fff446b8df57828cc96189de4b4e928e3f06d815d64e5b"
          "c15124a02ffd39859b3e2476da03bc0235ca86df623af2a5631779809e9fd04a");
    BYTES("hmac_blake2s", no_args, 0, "key", 3, abc, sizeof abc,
          "0018bfddc0c878b3e270c6e59b35af01e164a42d89499c9447a90b58a4d60eb3");
    BYTES("hmac_blake2b", no_args, 0, (const char *)long_key, sizeof long_key,
          abc, sizeof abc,
          "047f6ef3d5b3c31b5d2d1a987e4ac9261d92541cab6a0906b85934f5ca6e4090"
          "d514d6a86455931e7c35094b86857777fa968eaac0d1a65a6416f6dd0cf096dd");
    BYTES("hmac_blake2s", no_args, 0, (const char *)long_key, sizeof long_key,
          abc, sizeof abc,
          "fac9e7320b78648ca7bb87e3abd5d1fd9e41fb59936a5412b20569d855d1e07e");
    BYTES("blake2b_mac", no_args, 0, (const char *)blake2_abc_key,
          sizeof blake2_abc_key, abc, sizeof abc,
          "5c6a9a4ae911c02fb7e71a991eb9aea371ae993d4842d206e6020d46f5e41358"
          "c6d5c277c110ef86c959ed63e6ecaaaceaaff38019a43264ae06acf73b9550b1");
    BYTES("blake2s_mac", no_args, 0, (const char *)blake2_abc_key,
          sizeof blake2_abc_key, abc, sizeof abc,
          "3f9723437b033bf0c1f4df43cafd0776068cb0a95912de13f3b2952a3aba764d");
    BYTES("blake2b_mac", no_args, 0, (const char *)max_key, 64, abc,
          sizeof abc,
          "3c569549b81496c99e1ffd21db84adb49e43ce709bd433853189e2101ededca2"
          "fbe1f39f63307ed3023b9c500711b25043860ad18e41677bcb6d4ffd29b69361");
    BYTES("blake2s_mac", no_args, 0, (const char *)max_key, 32, abc,
          sizeof abc,
          "0e47d3f7598e204fa9804f5bad6c24f2b66b9ba487e6e8a27970dc688628d50b");
    BYTES("sha512_256", no_args, 0, NULL, 0, abc, sizeof abc,
          "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23");
    BYTES("sha3_224", no_args, 0, NULL, 0, abc, sizeof abc,
          "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf");
    BYTES("sha3_384", no_args, 0, NULL, 0, abc, sizeof abc,
          "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2"
          "98d88cea927ac7f539f1edf228376d25");
    BYTES("keccak512", no_args, 0, NULL, 0, abc, sizeof abc,
          "18587dc2ea106b9a1563e32b3312421ca164c7f1f07bc922a9c83d77cea3a1e5"
          "d0c69910739025372dc14ac9642629379540c17e2a65b19d77aa511a9d00bb96");
    BYTES("shake128_256", no_args, 0, NULL, 0, abc, sizeof abc,
          "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8");
    BYTES("shake256_512", no_args, 0, NULL, 0, abc, sizeof abc,
          "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
          "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4");
    BYTES("kmac128", no_args, 0, hmac_key, sizeof hmac_key - 1, abc,
          sizeof abc,
          "95207afe1b851f2d823c79506441aae70a4248180541e6ec946cb2507429aa64");
    BYTES("kmac256", no_args, 0, hmac_key, sizeof hmac_key - 1, abc,
          sizeof abc,
          "b76ca775a95ffaa8d95fd9072d2bb6af66e7b35f6c0835ae795c16e4d070dae2"
          "eeba18178cafaae2dc8513fe2a2e4430a235a749ceb40a0c67d8670de25c41b3");
    BYTES("blake3_keyed", no_args, 0, (const char *)blake3_test_key,
          sizeof blake3_test_key, NULL, 0,
          "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26");
    BYTES("ripemd160", no_args, 0, NULL, 0, abc, sizeof abc,
          "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc");
    BYTES("sm4_cmac", no_args, 0, (const char *)sm4_test_key,
          sizeof sm4_test_key, abc, sizeof abc,
          "8e75238ac2672a6aee408c1e251854d8");
    BYTES("aes_cmac", no_args, 0, (const char *)block_test_key256,
          sizeof block_test_key256, abc, sizeof abc,
          "366a291e42b9a28bedad0b256afdf91e");
    BYTES("camellia_cmac", no_args, 0, (const char *)block_test_key256,
          sizeof block_test_key256, abc, sizeof abc,
          "c43a2d2d93d2ca8f3fb83e96e44fc8f0");
    BYTES("aria_cmac", no_args, 0, (const char *)block_test_key256,
          sizeof block_test_key256, abc, sizeof abc,
          "efc34e6f5ab4961a0aec7a12f2dbc1f0");
    BYTES("seed_cmac", no_args, 0, (const char *)sm4_test_key,
          sizeof sm4_test_key, abc, sizeof abc,
          "f30bc81af4c662ab10162f2a292da905");

    /* RFC 9861 Appendix test vectors, all with the empty customization
     * string; the inputs are the RFC's ptn(n) pattern, i % 251. */
    for (i = 0; i < 3; ++i)
    {
        static const size_t lens[3] = {0, 8191, 8192};
        static const char *const expected[3] = {
            "1ac2d450fc3b4205d19da7bfca1b37513c0803577ac7167f06fe2ce1f0ef39e5",
            "1b577636f723643e990cc7d6a659837436fd6a103626600eb8301cd1dbe553d6",
            "48f256f6772f9edfb6a8b661ec92dc93b95ebd05a08a17b39ae3490870c926c3"};
        unsigned char *data = make_input(lens[i]);
        BYTES("kt128", no_args, 0, NULL, 0, data, lens[i], expected[i]);
        free(data);
    }
    {
        unsigned char *data = make_input(0);
        BYTES("turboshake128_256", no_args, 0, NULL, 0, data, 0,
              "1e415f1c5983aff2169217277d17bb538cd945a397ddec541f1ce41af2c1b74c");
        BYTES("keccak224", no_args, 0, NULL, 0, data, 0,
              "f71837502ba8e10837bdd8d365adb85591895602fc552b48b7390abd");
        BYTES("keccak384", no_args, 0, NULL, 0, data, 0,
              "2c23146a63a29acf99e73b88f8c24eaa7dc60aa771780ccc006afbfa8fe2479b"
              "2dd2b21362337441ac12b515911957ff");
        BYTES("kt256", no_args, 0, NULL, 0, data, 0,
              "b23d2e9cea9f4904e02bec06817fc10ce38ce8e93ef4c89e6537076af8646404"
              "e3e8b68107b8833a5d30490aa33482353fd4adc7148ecb782855003aaebde4a9");
        free(data);
    }
    {
        unsigned char *data = make_input(8192);
        BYTES("kt256", no_args, 0, NULL, 0, data, 8192,
              "c6ee8e2ad3200c018ac87aaa031cdac22121b412d07dc6e0dccbb53423747e9a"
              "1c18834d99df596cf0cf4b8dfafb7bf02d139d0c9035725adc1a01b7230a41fa");
        free(data);
    }
    {
        unsigned char *data = make_input(4913);
        BYTES("turboshake128_256", no_args, 0, NULL, 0, data, 4913,
              "d4976eb56bcf118520582b709f73e1d6853e001fdaf80e1b13e0d0599d5fb372");
        free(data);
    }
    {
        unsigned char *data = make_input(0);
        BYTES("turboshake256_512", no_args, 0, NULL, 0, data, 0,
              "367a329dafea871c7802ec67f905ae13c57695dc2c6663c61035f59a18f8e7db"
              "11edc0e12e91ea60eb6b32df06dd7f002fbafabb6e13ec1cc20d995547600db0");
        free(data);
    }

    if (failures != 0)
    {
        printf("%d failure(s)\n", failures);
        return 1;
    }
    printf("all vectors match\n");
    return 0;
}
