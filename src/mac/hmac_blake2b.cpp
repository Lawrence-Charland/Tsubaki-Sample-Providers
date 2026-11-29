// SPDX-License-Identifier: GPL-2.0-only
// Helped by DeepSeek

// tsubaki dynamic provider: HMAC-BLAKE2b (keyed, 64-byte digest). Any non-empty
// key is accepted; HMAC hashes an over-long key instead of rejecting it.

#include "blake2.hpp"
#include "dynamic_provider_header.hpp"
#include "hmac.hpp"
#include "provider_common.hpp"

#include <expected>
#include <string>
#include <string_view>
#include <system_error>

namespace
{
using core = provider_common::hmac<provider_common::blake2b_hmac_core,
                                   provider_common::blake2b_hmac_core::block_bytes>;
} // namespace

namespace tsubaki::provider
{
extern "C"
{
    const char *tsubaki_provider_name() noexcept
    {
        return "hmac_blake2b";
    }

    const char *tsubaki_algo_info() noexcept
    {
        return "Digest:     64 bytes\n"
               "Key:        any length\n"
               "Note:       HMAC-BLAKE2b (RFC 2104 over the RFC 7693 digest).\n"
               "            Not the same construction as blake2b512_mac, which is BLAKE2b's\n"
               "            own keyed mode.\n"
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
        return key != nullptr && length != 0;
    }

    tsubaki_checksum_result tsubaki_checksum_file(const char *path,
                                                  const char *key,
                                                  std::size_t length) noexcept
    {
        tsubaki_checksum_result result{};
        std::expected<std::string, std::error_code> out;
        try
        {
            core hasher(std::string_view(key != nullptr ? key : "", length));
            provider_common::hash_file(hasher, path, out);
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
