/* SPDX-License-Identifier: GPL-2.0-only */

#if !defined(_WIN32)
/* open(), read(), O_CLOEXEC and ssize_t are POSIX; strict C11 hides them. */
#define _POSIX_C_SOURCE 200809L
#endif

#include "provider_common.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#define TSUBAKI_READ_BUFFER 65536u

/* Wide enough for every digest this tree produces: the widest is 64 bytes,
 * and TSUBAKI_MAX_RESULT_LENGTH admits 128. */
#define TSUBAKI_MAX_DIGEST 128u

static int open_readonly(const char *path)
{
#if defined(_WIN32)
    /* tsubaki hands out UTF-8; the Windows filesystem wants UTF-16.
     * _O_BINARY keeps CRLF translation and the 0x1A EOF rule out of the
     * digest. */
    const int length = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
    if (length <= 1)
        return -1;
    wchar_t *wide = (wchar_t *)malloc((size_t)length * sizeof(wchar_t));
    if (wide == NULL)
    {
        errno = ENOMEM;
        return -1;
    }
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wide, length);
    const int fd = _wopen(wide, _O_RDONLY | _O_NOINHERIT | _O_BINARY);
    free(wide);
    return fd;
#else
    return open(path, O_RDONLY | O_CLOEXEC);
#endif
}

static void close_fd(int fd)
{
#if defined(_WIN32)
    _close(fd);
#else
    close(fd);
#endif
}

void tsubaki_hex(const uint8_t *data, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; ++i)
    {
        out[2 * i] = digits[data[i] >> 4];
        out[2 * i + 1] = digits[data[i] & 0x0f];
    }
    out[2 * len] = '\0';
}

int tsubaki_hash_file(const char *path, void *state,
                      const tsubaki_hash_ops *ops, char *hex, size_t hex_cap)
{
    uint8_t digest[TSUBAKI_MAX_DIGEST];
    size_t digest_len = 0;
    uint8_t buffer[TSUBAKI_READ_BUFFER];
    const int fd = open_readonly(path);

    if (fd < 0)
        return errno;

    for (;;)
    {
#if defined(_WIN32)
        const int got =
            _read(fd, buffer, (unsigned int)sizeof buffer);
#else
        const ssize_t got = read(fd, buffer, sizeof buffer);
#endif
        if (got < 0)
        {
            if (errno == EINTR)
                continue;
            const int error = errno;
            close_fd(fd);
            return error;
        }
        if (got == 0)
            break;
        ops->update(state, buffer, (size_t)got);
    }
    close_fd(fd);

    ops->final(state, digest, &digest_len);
    if (digest_len * 2 + 1 > hex_cap)
        return EOVERFLOW;
    tsubaki_hex(digest, digest_len, hex);
    return 0;
}

const char *tsubaki_args_at(const tsubaki_args *args, size_t index)
{
    if (args->content == NULL || index >= args->count ||
        args->content[index].contentc == 0 ||
        args->content[index].contentv == NULL)
        return "";
    return args->content[index].contentv[0];
}

size_t tsubaki_args_count(const tsubaki_args *args, size_t index)
{
    if (args->content == NULL || index >= args->count)
        return 0;
    return args->content[index].contentc;
}

bool tsubaki_parse_size(const char *text, size_t lo, size_t hi, size_t *out)
{
    size_t value = 0;
    const char *p;

    if (text == NULL || *text == '\0')
        return false;
    for (p = text; *p != '\0'; ++p)
    {
        if (*p < '0' || *p > '9')
            return false;
        value = value * 10 + (size_t)(*p - '0');
        if (value > hi)
            return false;
    }
    if (value < lo)
        return false;
    *out = value;
    return true;
}

int tsubaki_hex_value(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

bool tsubaki_parse_hex(const char *key, size_t key_len, uint8_t *out,
                       size_t out_len)
{
    size_t i;

    if (key == NULL || key_len != 2 * out_len)
        return false;
    for (i = 0; i < out_len; ++i)
    {
        const int hi = tsubaki_hex_value(key[2 * i]);
        const int lo = tsubaki_hex_value(key[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return false;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return true;
}

bool tsubaki_decode_key_bytes(const char *key, size_t key_len, uint8_t *out,
                              size_t out_len)
{
    if (key == NULL)
        return false;
    if (key_len == out_len)
    {
        memcpy(out, key, out_len);
        return true;
    }
    return tsubaki_parse_hex(key, key_len, out, out_len);
}

bool tsubaki_decode_key_variable(const char *key, size_t key_len, uint8_t *out,
                                 size_t *out_len)
{
    if (key == NULL)
        return false;
    if (key_len == 32 || key_len == 48 || key_len == 64)
    {
        const size_t n = key_len / 2;
        if (tsubaki_parse_hex(key, key_len, out, n))
        {
            *out_len = n;
            return true;
        }
    }
    if (key_len == 16 || key_len == 24 || key_len == 32)
    {
        memcpy(out, key, key_len);
        *out_len = key_len;
        return true;
    }
    return false;
}
