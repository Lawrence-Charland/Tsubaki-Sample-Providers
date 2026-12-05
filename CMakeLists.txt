# SPDX-License-Identifier: GPL-2.0-only

cmake_minimum_required(VERSION 3.16)
project(tsubaki-providers LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Every module lands directly in the build directory, so a single
# TSUBAKI_DYNAMIC_PROVIDER_PATHS entry covers the whole set.
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

# Cores shared by more than one module. Static, so each module carries only
# the objects it actually references.
add_library(tsubaki_c_core STATIC
    src/provider_common.c
    src/sha512_core.c
    src/hmac_sha512.c
    src/keccak_core.c
    src/cshake_core.c
    src/kangarootwelve.c
    src/crc_core.c
    src/blake2_core.c
    src/hmac_blake2.c
    src/kmac_core.c
    src/blake3_core.c
    src/sm3_core.c
    src/hmac_sm3.c
    src/cmac_core.c
    src/sm4_core.c
    src/aes_core.c
    src/seed_core.c
    src/camellia_core.c
    src/aria_core.c)
set_target_properties(tsubaki_c_core PROPERTIES
    POSITION_INDEPENDENT_CODE ON)
target_include_directories(tsubaki_c_core PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/include")
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(tsubaki_c_core PRIVATE -Wall -Wextra -fvisibility=hidden)
endif()

# tsubaki loads files whose extension is .so on POSIX and .dll on Windows, and
# it does not strip a "lib" prefix, so the output name has to be the algorithm
# name itself.
function(tsubaki_provider name)
    add_library(${name} MODULE ${ARGN})
    target_link_libraries(${name} PRIVATE tsubaki_c_core)
    set_target_properties(${name} PROPERTIES
        PREFIX ""
        OUTPUT_NAME "${name}")
    if(CYGWIN)
        set_target_properties(${name} PROPERTIES SUFFIX ".so")
    endif()
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${name} PRIVATE -Wall -Wextra -fvisibility=hidden)
        if(WIN32)
            target_link_options(${name} PRIVATE -static)
        endif()
    endif()
endfunction()

tsubaki_provider(adler32     hash/adler32.c)
tsubaki_provider(xxh64       hash/xxh64.c)
tsubaki_provider(sm3         hash/sm3.c)
tsubaki_provider(ripemd160   hash/ripemd160.c)
tsubaki_provider(sha512_224  hash/sha512_224.c)
tsubaki_provider(sha512_256  hash/sha512_256.c)
tsubaki_provider(hmac_sha512_224 mac/hmac_sha512_224.c)
tsubaki_provider(hmac_sha512_256 mac/hmac_sha512_256.c)
tsubaki_provider(keccak224       hash/keccak224.c)
tsubaki_provider(keccak256       hash/keccak256.c)
tsubaki_provider(keccak384       hash/keccak384.c)
tsubaki_provider(keccak512       hash/keccak512.c)
tsubaki_provider(sha3_224        hash/sha3_224.c)
tsubaki_provider(sha3_384        hash/sha3_384.c)
tsubaki_provider(shake128_256    hash/shake128_256.c)
tsubaki_provider(shake256_512    hash/shake256_512.c)
tsubaki_provider(turboshake128_256 hash/turboshake128_256.c)
tsubaki_provider(turboshake256_512 hash/turboshake256_512.c)
tsubaki_provider(cshake128     hash/cshake128.c)
tsubaki_provider(cshake256     hash/cshake256.c)
tsubaki_provider(kt128         hash/kt128.c)
tsubaki_provider(kt256         hash/kt256.c)
tsubaki_provider(crc32         hash/crc32.c)
tsubaki_provider(crc64         hash/crc64.c)
tsubaki_provider(blake2b       hash/blake2b.c)
tsubaki_provider(blake2s       hash/blake2s.c)
tsubaki_provider(blake2b_mac   mac/blake2b_mac.c)
tsubaki_provider(blake2s_mac   mac/blake2s_mac.c)
tsubaki_provider(hmac_blake2b  mac/hmac_blake2b.c)
tsubaki_provider(hmac_blake2s  mac/hmac_blake2s.c)
tsubaki_provider(kmac128       mac/kmac128.c)
tsubaki_provider(kmac256       mac/kmac256.c)
tsubaki_provider(blake3        hash/blake3.c)
tsubaki_provider(blake3_keyed  mac/blake3_keyed.c)
tsubaki_provider(hmac_sm3      mac/hmac_sm3.c)
tsubaki_provider(sm4_cmac      mac/sm4_cmac.c)
tsubaki_provider(aes_cmac      mac/aes_cmac.c)
tsubaki_provider(seed_cmac     mac/seed_cmac.c)
tsubaki_provider(camellia_cmac mac/camellia_cmac.c)
tsubaki_provider(aria_cmac     mac/aria_cmac.c)

# Vector check: cmake --build <dir> && ctest --test-dir <dir> --output-on-failure
option(BUILD_TESTING "Build the vector check" ON)
if(BUILD_TESTING)
    enable_testing()
    add_executable(check_vectors tests/check_vectors.c)
    target_include_directories(check_vectors PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/tests")
    target_link_libraries(check_vectors PRIVATE ${CMAKE_DL_LIBS})
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(check_vectors PRIVATE -Wall -Wextra)
    endif()
    add_test(NAME check_vectors COMMAND check_vectors)
    set_tests_properties(check_vectors PROPERTIES
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}")
endif()
