// SPDX-License-Identifier: GPL-2.0-only
// Helped by DeepSeek

// CRC as the catalogue defines it: a generator polynomial, an initial value,
// input and output reflection, and a final XOR. Every widely used file CRC is
// one of these parameter sets, and they differ only in those numbers and in
// the width — the loop is always the same. A CRC is a checksum, not a digest:
// its whole value fits in four or eight bytes and it detects transfer damage,
// not tampering.

#ifndef TSUBAKI_PROVIDER_CRC_HPP
#define TSUBAKI_PROVIDER_CRC_HPP

#include <array>
#include <cstddef>
#include <cstdint>

namespace provider_common
{
namespace detail
{
template <typename T> constexpr T reflect(T value) noexcept
{
    T out = 0;
    for (unsigned bit = 0; bit < sizeof(T) * 8; ++bit)
    {
        out = static_cast<T>((out << 1) | (value & 1));
        value = static_cast<T>(value >> 1);
    }
    return out;
}
} // namespace detail

// T is the width, Poly the normal form of the polynomial with its implicit top
// bit dropped, and Init, RefIn, RefOut and XorOut the catalogue values. The
// table is built once per parameter set and shared by every instance.
template <typename T, T Poly, T Init, bool RefIn, bool RefOut, T XorOut>
class crc
{
  private:
    static constexpr std::size_t width = sizeof(T) * 8;
    static constexpr T top_bit = static_cast<T>(T{1} << (width - 1));

    static const std::array<T, 256> &table() noexcept
    {
        static const std::array<T, 256> built = []
        {
            std::array<T, 256> t{};
            // A reflected CRC walks the polynomial right to left, so its table
            // is built from the reversed constant: 0x04C11DB7 becomes 0xEDB88320.
            constexpr T reversed_poly = detail::reflect(Poly);
            for (std::size_t i = 0; i < 256; ++i)
            {
                T value = static_cast<T>(i);
                if constexpr (RefIn)
                {
                    for (unsigned bit = 0; bit < 8; ++bit)
                        value = (value & 1)
                                    ? static_cast<T>((value >> 1) ^ reversed_poly)
                                    : static_cast<T>(value >> 1);
                }
                else
                {
                    value = static_cast<T>(value << (width - 8));
                    for (unsigned bit = 0; bit < 8; ++bit)
                        value = (value & top_bit)
                                    ? static_cast<T>((value << 1) ^ Poly)
                                    : static_cast<T>(value << 1);
                }
                t[i] = value;
            }
            return t;
        }();
        return built;
    }

    T state_ = Init;

  public:
    void update(const std::uint8_t *input, std::size_t input_len) noexcept
    {
        const auto &t = table();
        for (std::size_t i = 0; i < input_len; ++i)
        {
            if constexpr (RefIn)
                state_ =
                    static_cast<T>(t[(state_ ^ input[i]) & 0xff] ^ (state_ >> 8));
            else
                state_ = static_cast<T>(
                    t[((state_ >> (width - 8)) ^ input[i]) & 0xff] ^ (state_ << 8));
        }
    }

    // The value is written big-endian, the way every CRC is spelled in
    // listings: zlib's 0x352441c2 for "abc" reads back as 352441c2. The
    // register is reflected only when the two flags disagree, because a
    // reflected table already leaves it in the output orientation.
    std::array<std::uint8_t, sizeof(T)> finalize() const noexcept
    {
        T value = RefIn != RefOut ? detail::reflect(state_) : state_;
        value = static_cast<T>(value ^ XorOut);
        std::array<std::uint8_t, sizeof(T)> out{};
        for (std::size_t i = 0; i < sizeof(T); ++i)
            out[i] = static_cast<std::uint8_t>(value >> (8 * (sizeof(T) - 1 - i)));
        return out;
    }
};

// CRC-32, the reflected IEEE 802.3 polynomial that zlib, PKZIP and Ethernet
// use. The default of the crc32 module.
using crc32_ieee =
    crc<std::uint32_t, 0x04C11DB7u, 0xFFFFFFFFu, true, true, 0xFFFFFFFFu>;
// CRC-32C (Castagnoli), ext4, btrfs and iSCSI.
using crc32_castagnoli =
    crc<std::uint32_t, 0x1EDC6F41u, 0xFFFFFFFFu, true, true, 0xFFFFFFFFu>;
// CRC-32/BZIP2, MSB-first with the same polynomial as IEEE.
using crc32_bzip2 =
    crc<std::uint32_t, 0x04C11DB7u, 0xFFFFFFFFu, false, false, 0xFFFFFFFFu>;
// CRC-32/MPEG-2, what an MPEG-2 transport stream carries.
using crc32_mpeg2 =
    crc<std::uint32_t, 0x04C11DB7u, 0xFFFFFFFFu, false, false, 0x00000000u>;
// CRC-32/POSIX, the traditional cksum(1) value.
using crc32_posix =
    crc<std::uint32_t, 0x04C11DB7u, 0x00000000u, false, false, 0xFFFFFFFFu>;
// CRC-32/JAMCRC, the same loop as IEEE without the final complement.
using crc32_jamcrc =
    crc<std::uint32_t, 0x04C11DB7u, 0xFFFFFFFFu, true, true, 0x00000000u>;
// CRC-32/XFER, the narrow polynomial xmodem tools use.
using crc32_xfer =
    crc<std::uint32_t, 0x000000AFu, 0x00000000u, false, false, 0x00000000u>;
// CRC-32/AUTOSAR, the automotive profile with the 0xF4ACFB13 polynomial.
using crc32_autosar =
    crc<std::uint32_t, 0xF4ACFB13u, 0xFFFFFFFFu, true, true, 0xFFFFFFFFu>;
// CRC-64/XZ (ECMA-182), the checksum the xz container stores per block.
using crc64_xz =
    crc<std::uint64_t, 0x42F0E1EBA9EA3693ull, 0xFFFFFFFFFFFFFFFFull, true, true,
        0xFFFFFFFFFFFFFFFFull>;
} // namespace provider_common

#endif
