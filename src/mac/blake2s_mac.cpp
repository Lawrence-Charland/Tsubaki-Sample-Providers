// SPDX-License-Identifier: GPL-2.0-only
// Helped by DeepSeek

// tsubaki dynamic provider: BLAKE2s keyed mode (RFC 7693) with the parameter
// block exposed. The built-in blake2s256_mac fixes the digest length, the salt
// and the personalization string to their defaults; this provider lets them be
// chosen while keeping BLAKE2's own key mixing instead of HMAC.

#include "blake2.hpp"
#include "dynamic_provider_header.hpp"
#include "hex_key.hpp"
#include "provider_common.hpp"

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <system_error>

namespace
{
struct config
{
    std::size_t out_len = 32;
    std::array<std::uint8_t, 16> salt{};
    std::array<std::uint8_t, 16> personal{};
};

// take_args() runs once, on the main thread, before any file is hashed. The
// checksum callback then reads this from several worker threads at once, so
// nothing here is written after take_args() returns.
config settings;

// RFC 7693 caps the BLAKE2s key at the digest width.
constexpr std::size_t max_key_len = 32;

bool key_valid(const char *key, std::size_t length) noexcept
{
    return key != nullptr && length != 0 && length <= max_key_len;
}

constexpr const char *arg_script =
    "{\n"
    "    entry_name = length;\n"
    "    entry_type = option;\n"
    "    long_name = length;\n"
    "    max_value_count = 1;\n"
    "    explanations = digest length in bytes, 1 to 32;\n"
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

constexpr const char *usage_error =
    "blake2s_mac: --length takes a byte count from 1 to 32; --salt and "
    "--personal take exactly 32 hex characters (16 bytes).";
} // namespace

namespace tsubaki::provider
{
extern "C"
{
    const char *tsubaki_provider_name() noexcept
    {
        return "blake2s_mac";
    }

    const char *tsubaki_algo_info() noexcept
    {
        return "Digest:     32 bytes by default, 1 to 32 with --length\n"
               "Key:        1-32 bytes\n"
               "Note:       BLAKE2s keyed mode (RFC 7693) with salt and personalization as\n"
               "            parameters. The built-in blake2s256_mac is the same construction\n"
               "            with those fixed to their defaults; HMAC-BLAKE2s is another one.\n"
               "            Part of tsubaki-providers:\n"
               "            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers.";
    }

    bool tsubaki_is_keyed() noexcept
    {
        return true;
    }

    bool tsubaki_check_key(const char *key,
                           std::size_t length) noexcept
    {
        return key_valid(key, length);
    }

    bool tsubaki_need_more_args() noexcept
    {
        return true;
    }

    const char *tsubaki_arg_definition() noexcept
    {
        return arg_script;
    }

    const char *tsubaki_take_args(tsubaki_pass_content *content,
                                  std::size_t cnt) noexcept
    {
        const provider_common::passed_args args{content, cnt};
        if (args.count_at(0) > 1 || args.count_at(1) > 1 || args.count_at(2) > 1)
            return usage_error;

        const std::string_view length = args.at(0);
        if (!length.empty())
        {
            std::size_t parsed = 0;
            if (!provider_common::parse_size(length, 1, 32, parsed))
                return usage_error;
            settings.out_len = parsed;
        }

        const std::string_view salt = args.at(1);
        if (!salt.empty() &&
            !provider_common::parse_hex(salt.data(), salt.size(),
                                        settings.salt.data(),
                                        settings.salt.size()))
            return usage_error;

        const std::string_view personal = args.at(2);
        if (!personal.empty() &&
            !provider_common::parse_hex(personal.data(), personal.size(),
                                        settings.personal.data(),
                                        settings.personal.size()))
            return usage_error;

        return "";
    }

    tsubaki_checksum_result tsubaki_checksum_file(const char *path,
                                                  const char *key,
                                                  std::size_t length) noexcept
    {
        tsubaki_checksum_result result{};
        std::expected<std::string, std::error_code> out;
        if (!key_valid(key, length))
        {
            out = std::unexpected(
                std::error_code(EINVAL, std::system_category()));
        }
        else
        {
            try
            {
                provider_common::blake2s hasher(
                    settings.out_len, settings.salt, settings.personal,
                    reinterpret_cast<const std::uint8_t *>(key), length);
                provider_common::hash_file(hasher, path, out);
            }
            catch (...)
            {
                out = provider_common::allocation_failure();
            }
        }
        provider_common::deliver(out, result);
        return result;
    }
}
} // namespace tsubaki::provider
