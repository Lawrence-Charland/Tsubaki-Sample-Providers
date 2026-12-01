# SPDX-License-Identifier: GPL-2.0-only
# Helped by DeepSeek

cmake_minimum_required(VERSION 3.16)
project(tsubaki-providers LANGUAGES CXX)

# Same platform floor as tsubaki itself: files are read through fcntl.h and
# unistd.h on POSIX, io.h and _wopen on Windows, and the module is loaded with
# dlopen or LoadLibrary.

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# The contract header ships here as a copy of tsubaki's. Point
# -DTSUBAKI_INCLUDE_DIR=<tsubaki>/include to build the same sources against
# that tree instead of this copy.
set(TSUBAKI_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include"
    CACHE PATH "Directory holding dynamic_provider_header.hpp")
if(NOT EXISTS "${TSUBAKI_INCLUDE_DIR}/dynamic_provider_header.hpp")
    message(FATAL_ERROR
        "dynamic_provider_header.hpp was not found in ${TSUBAKI_INCLUDE_DIR}. "
        "Set -DTSUBAKI_INCLUDE_DIR to a directory that holds it.")
endif()

# Every module lands directly in the build directory, so a single
# TSUBAKI_DYNAMIC_PROVIDER_PATHS entry covers the whole set.
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

# tsubaki loads files whose extension is .so on POSIX and .dll on Windows, and
# it does not strip a "lib" prefix, so the output name has to be the algorithm
# name itself.
function(tsubaki_provider name)
    add_library(${name} MODULE ${ARGN})
    # TSUBAKI_INCLUDE_DIR comes first so an external tsubaki tree, when given,
    # supplies the contract header instead of our copy in include/.
    target_include_directories(${name} PRIVATE
        "${TSUBAKI_INCLUDE_DIR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/include")
    set_target_properties(${name} PROPERTIES
        PREFIX ""
        OUTPUT_NAME "${name}"
        CXX_VISIBILITY_PRESET default)
    # On Cygwin a MODULE library is a .dll, but tsubaki only dlopen's files
    # named *.so. Linux, macOS and the BSDs already produce .so here.
    if(CYGWIN)
        set_target_properties(${name} PROPERTIES SUFFIX ".so")
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${name} PRIVATE -Wall -Wextra)
        if(WIN32)
            # LoadLibrary fails on a module that still imports libstdc++-6.dll
            # or libwinpthread-1.dll; a Windows machine has neither.
            target_link_options(${name} PRIVATE -static)
        endif()
    endif()
endfunction()

# Unkeyed digests.
tsubaki_provider(blake3      src/hash/blake3.cpp)
tsubaki_provider(keccak224   src/hash/keccak224.cpp)
tsubaki_provider(keccak256   src/hash/keccak256.cpp)
tsubaki_provider(keccak384   src/hash/keccak384.cpp)
tsubaki_provider(keccak512   src/hash/keccak512.cpp)
tsubaki_provider(shake128_256 src/hash/shake128_256.cpp)
tsubaki_provider(shake256_512 src/hash/shake256_512.cpp)
tsubaki_provider(turboshake128_256 src/hash/turboshake128_256.cpp)
tsubaki_provider(turboshake256_512 src/hash/turboshake256_512.cpp)
tsubaki_provider(kt128       src/hash/kt128.cpp)
tsubaki_provider(kt256       src/hash/kt256.cpp)
tsubaki_provider(ripemd160   src/hash/ripemd160.cpp)
tsubaki_provider(sha512_224  src/hash/sha512_224.cpp)
tsubaki_provider(sha512_256  src/hash/sha512_256.cpp)
tsubaki_provider(sm3         src/hash/sm3.cpp)
tsubaki_provider(sha3_224    src/hash/sha3_224.cpp)
tsubaki_provider(sha3_384    src/hash/sha3_384.cpp)

# Parameterised hashes; these use the extra-argument channel of the ABI.
tsubaki_provider(blake2b     src/hash/blake2b.cpp)
tsubaki_provider(blake2s     src/hash/blake2s.cpp)
tsubaki_provider(cshake128   src/hash/cshake128.cpp)
tsubaki_provider(cshake256   src/hash/cshake256.cpp)

# Checksums: four or eight bytes wide, only usable because the minimum
# checksum width dropped to CRC32's. crc32 carries the whole CRC-32 family
# behind --variant, so eight parameter sets still cost one module.
tsubaki_provider(crc32       src/hash/crc32.cpp)
tsubaki_provider(crc64       src/hash/crc64.cpp)
tsubaki_provider(adler32     src/hash/adler32.cpp)
tsubaki_provider(xxh64       src/hash/xxh64.cpp)

# Keyed / MAC constructions.
tsubaki_provider(blake3_keyed src/mac/blake3_keyed.cpp)
# BLAKE2's own keyed mode with the parameter block exposed, so these two also
# use the extra-argument channel.
tsubaki_provider(blake2b_mac src/mac/blake2b_mac.cpp)
tsubaki_provider(blake2s_mac src/mac/blake2s_mac.cpp)
tsubaki_provider(kmac128     src/mac/kmac128.cpp)
tsubaki_provider(kmac256     src/mac/kmac256.cpp)
tsubaki_provider(hmac_sm3    src/mac/hmac_sm3.cpp)
tsubaki_provider(hmac_blake2b src/mac/hmac_blake2b.cpp)
tsubaki_provider(hmac_blake2s src/mac/hmac_blake2s.cpp)
tsubaki_provider(hmac_sha512_224 src/mac/hmac_sha512_224.cpp)
tsubaki_provider(hmac_sha512_256 src/mac/hmac_sha512_256.cpp)
tsubaki_provider(sm4_cmac    src/mac/sm4_cmac.cpp)
tsubaki_provider(aes_cmac    src/mac/aes_cmac.cpp)
tsubaki_provider(seed_cmac   src/mac/seed_cmac.cpp)
tsubaki_provider(aria_cmac   src/mac/aria_cmac.cpp)
tsubaki_provider(camellia_cmac src/mac/camellia_cmac.cpp)

# Vector check: cmake --build <dir> && ctest --test-dir <dir> --output-on-failure
enable_testing()
add_executable(check_vectors tests/check_vectors.cpp)
target_include_directories(check_vectors PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests")
target_compile_options(check_vectors PRIVATE -Wall -Wextra)
if(WIN32 AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_link_options(check_vectors PRIVATE -static)
endif()
add_test(NAME provider_vectors COMMAND check_vectors)
