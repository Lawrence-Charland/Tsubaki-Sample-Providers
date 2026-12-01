// SPDX-License-Identifier: GPL-2.0-only
// Helped by DeepSeek

// tsubaki dynamic provider: the CRC-32 family. One module and eight parameter
// sets, because they share a width, a table shape and a purpose — a 4-byte
// checksum meant to catch transfer damage rather than tampering. --variant
// picks the set; with no argument the module is the zlib, PKZIP and Ethernet
// CRC-32 it always was, so a listing written without options still reads back.

#include "crc.hpp"
#include "dynamic_provider_header.hpp"
#include "provider_common.hpp"

#include <cstddef>
#include <expected>
#include <string>
#include <string_view>
#include <system_error>

namespace
{
enum class variant
{
    ieee,
    castagnoli,
    bzip2,
    mpeg2,
    posix,
    jamcrc,
    xfer,
    autosar,
};

// take_args() runs once, on the main thread, before any file is hashed. The
// checksum callback then reads this from several worker threads at once, so
// nothing here is written after take_args() returns.
variant selected = variant::ieee;

constexpr const char *arg_script =
    "{\n"
    "    entry_name = variant;\n"
    "    entry_type = option;\n"
    "    long_name = variant;\n"
    "    max_value_count = 1;\n"
    "    explanations = CRC-32 parameter set, ieee by default;\n"
    "}\n";

constexpr const char *usage_error =
    "crc32: --variant takes one of ieee, castagnoli, bzip2, mpeg2, posix, "
    "jamcrc, xfer or autosar.";

bool parse_variant(std::string_view name, variant &out) noexcept
{
    if (name == "ieee")
        out = variant::ieee;
    else if (name == "castagnoli")
        out = variant::castagnoli;
    else if (name == "bzip2")
        out = variant::bzip2;
    else if (name == "mpeg2")
        out = variant::mpeg2;
    else if (name == "posix")
        out = variant::posix;
    else if (name == "jamcrc")
        out = variant::jamcrc;
    else if (name == "xfer")
        out = variant::xfer;
    else if (name == "autosar")
        out = variant::autosar;
    else
        return false;
    return true;
}

template <typename Core>
void hash_with(const char *path,
               std::expected<std::string, std::error_code> &out)
{
    provider_common::hash_file<Core>(path, out);
}
} // namespace

namespace tsubaki::provider
{
extern "C"
{
    const char *tsubaki_provider_name() noexcept
    {
        return "crc32";
    }

    const char *tsubaki_algo_info() noexcept
    {
        return "Digest:     4 bytes\n"
               "Key:        none\n"
               "Note:       CRC-32, the zlib, PKZIP and Ethernet checksum, in eight\n"
               "            catalogue parameter sets: ieee (default), castagnoli (the\n"
               "            CRC-32C of ext4, btrfs and iSCSI), bzip2, mpeg2, posix,\n"
               "            jamcrc, xfer and autosar. Pick one with --variant, and\n"
               "            record it with -r--variant=NAME so verify reads the same\n"
               "            listing back. Not a cryptographic digest.\n"
               "            Part of tsubaki-providers:\n"
               "            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers.";
    }

    bool tsubaki_is_keyed() noexcept
    {
        return false;
    }

    bool tsubaki_check_key(const char *, std::size_t) noexcept
    {
        return true;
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
        if (args.count_at(0) > 1)
            return usage_error;

        // Assign unconditionally so a second take_args() in the same process
        // cannot inherit the variant of the first.
        variant parsed = variant::ieee;
        const std::string_view name = args.at(0);
        if (!name.empty() && !parse_variant(name, parsed))
            return usage_error;
        selected = parsed;
        return "";
    }

    tsubaki_checksum_result tsubaki_checksum_file(const char *path,
                                                  const char *,
                                                  std::size_t) noexcept
    {
        tsubaki_checksum_result result{};
        std::expected<std::string, std::error_code> out;
        try
        {
            switch (selected)
            {
            case variant::ieee:
                hash_with<provider_common::crc32_ieee>(path, out);
                break;
            case variant::castagnoli:
                hash_with<provider_common::crc32_castagnoli>(path, out);
                break;
            case variant::bzip2:
                hash_with<provider_common::crc32_bzip2>(path, out);
                break;
            case variant::mpeg2:
                hash_with<provider_common::crc32_mpeg2>(path, out);
                break;
            case variant::posix:
                hash_with<provider_common::crc32_posix>(path, out);
                break;
            case variant::jamcrc:
                hash_with<provider_common::crc32_jamcrc>(path, out);
                break;
            case variant::xfer:
                hash_with<provider_common::crc32_xfer>(path, out);
                break;
            case variant::autosar:
                hash_with<provider_common::crc32_autosar>(path, out);
                break;
            }
        }
        catch (...)
        {
            out = provider_common::allocation_failure();
        }
        provider_common::deliver(out, result);
        return result;
    }
}
} // namespace tsubaki::provider
