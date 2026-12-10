# tsubaki-providers

Forty algorithms for the dynamic provider ABI of
[tsubaki](https://github.com/Lawrence-Charland/Tsubaki-Next), written in C and
built by one CMake project. Each module is a standalone `.so` (`.dll` on
Windows) with no dependency beyond the C library, so a provider directory
holds the whole set.

为 [tsubaki](https://github.com/Lawrence-Charland/Tsubaki-Next) 的动态 provider
ABI 提供四十个算法，全部用 C 写成，由同一个 CMake 工程构建。每个模块都是独立的
`.so`（Windows 上是 `.dll`），除 C 库外没有依赖，一个目录就能放下全套。

| Module | Algorithm | Digest | Keyed |
| --- | --- | --- | --- |
| `adler32.so` | Adler-32 | 4 B | no |
| `aes_cmac.so` | AES-CMAC, 32/48/64 hex chars | 16 B | **yes** |
| `aria_cmac.so` | ARIA-CMAC (RFC 5794), 32/48/64 hex chars | 16 B | **yes** |
| `blake2b.so` | BLAKE2b, `--length` 1-64, `--salt`, `--personal` | 64 B | no |
| `blake2b_mac.so` | BLAKE2b keyed mode, 1-64 byte key, `--length`/`--salt`/`--personal` | 64 B | **yes** |
| `blake2s.so` | BLAKE2s, `--length` 1-32, `--salt`, `--personal` | 32 B | no |
| `blake2s_mac.so` | BLAKE2s keyed mode, 1-32 byte key, `--length`/`--salt`/`--personal` | 32 B | **yes** |
| `blake3.so` | BLAKE3 | 32 B | no |
| `blake3_keyed.so` | BLAKE3 keyed mode, 64 hex chars | 32 B | **yes** |
| `camellia_cmac.so` | Camellia-CMAC (RFC 3713), 32/48/64 hex chars | 16 B | **yes** |
| `cshake128.so` | cSHAKE128, `--custom`, `--length` 1-128 | 32 B | no |
| `cshake256.so` | cSHAKE256, `--custom`, `--length` 1-128 | 64 B | no |
| `crc32.so` | CRC-32, `--variant` ieee/castagnoli/bzip2/mpeg2/posix/jamcrc/xfer/autosar | 4 B | no |
| `crc64.so` | CRC-64/XZ (ECMA-182) | 8 B | no |
| `hmac_blake2b.so` | HMAC-BLAKE2b (RFC 2104 over the 64-byte digest) | 64 B | **yes** |
| `hmac_blake2s.so` | HMAC-BLAKE2s (RFC 2104 over the 32-byte digest) | 32 B | **yes** |
| `hmac_sha512_224.so` | HMAC-SHA-512/224 | 28 B | **yes** |
| `hmac_sha512_256.so` | HMAC-SHA-512/256 | 32 B | **yes** |
| `hmac_sm3.so` | HMAC-SM3 | 32 B | **yes** |
| `keccak224.so` | Keccak-224 (Ethereum padding) | 28 B | no |
| `keccak256.so` | Keccak-256 (Ethereum padding) | 32 B | no |
| `keccak384.so` | Keccak-384 | 48 B | no |
| `keccak512.so` | Keccak-512 | 64 B | no |
| `kmac128.so` | KMAC128 (SP 800-185), `--custom` | 32 B | **yes** |
| `kmac256.so` | KMAC256 (SP 800-185), `--custom` | 64 B | **yes** |
| `kt128.so` | KT128 / KangarooTwelve (RFC 9861), `--custom` | 32 B | no |
| `kt256.so` | KT256 / KangarooTwelve (RFC 9861), `--custom` | 64 B | no |
| `ripemd160.so` | RIPEMD-160 (ISO/IEC 10118-3) | 20 B | no |
| `seed_cmac.so` | SEED-CMAC (RFC 4269), 32 hex chars | 16 B | **yes** |
| `sha3_224.so` | SHA3-224 (FIPS 202) | 28 B | no |
| `sha3_384.so` | SHA3-384 (FIPS 202) | 48 B | no |
| `sha512_224.so` | SHA-512/224 (FIPS 180-4) | 28 B | no |
| `sha512_256.so` | SHA-512/256 (FIPS 180-4) | 32 B | no |
| `shake128_256.so` | SHAKE128, fixed 32-byte output | 32 B | no |
| `shake256_512.so` | SHAKE256, fixed 64-byte output | 64 B | no |
| `sm3.so` | SM3 (GB/T 32905-2016) | 32 B | no |
| `sm4_cmac.so` | SM4-CMAC, 32 hex chars | 16 B | **yes** |
| `turboshake128_256.so` | TurboSHAKE128 (RFC 9861) | 32 B | no |
| `turboshake256_512.so` | TurboSHAKE256 (RFC 9861) | 64 B | no |
| `xxh64.so` | XXH64, seed 0 | 8 B | no |

Two groups here need the newer tsubaki ABI rather than the original four
symbols:

- **Checksums** (`crc32`, `crc64`, `adler32`, `xxh64`) are four or eight bytes
  wide. `tsubaki` 2.1.3 reads them back because its listing parser
  now takes the checksum to be whatever precedes the first space; older builds
  guessed by width and turn every such line into a path.
- **Parameterised hashes** (`blake2b`, `blake2s`, `blake2b_mac`, `blake2s_mac`,
  `cshake128`, `cshake256`, `kt128`, `kt256`, `kmac128`, `kmac256`) define
  `tsubaki_need_more_args` as `true` and
  ship its friends. With the defaults each one reproduces the plain algorithm the name
  promises, so a listing written without options stays valid; `tsubaki
  algo <name>` prints the ArgParser script that says what the module
  accepts.

`crc32` is both a checksum and a parameterised hash: `--variant` picks one of
the eight CRC-32 parameter sets of the catalogue — `ieee` (the default, and the
CRC-32 zlib, PKZIP and Ethernet use), `castagnoli` (CRC-32C, which used to be a
module of its own), `bzip2`, `mpeg2`, `posix`, `jamcrc`, `xfer` and `autosar` —
while the bare `crc32` stays byte for byte the checksum this module always
produced. A listing records the module name and nothing else, so record the
switch too: `-r--variant=castagnoli` writes the `# Argument:` line that
`verify` replays. A listing written before the merge still says `# Algorithm:
crc32c`; rewrite that header to `crc32` and add `# Argument:
--variant=castagnoli` to read it back.

上面两组依赖新版 ABI，而不是最早的四个符号：

- **校验和**（`crc32`、`crc64`、`adler32`、`xxh64`）只有 4 或 8 字节。
  tsubaki 2.1.3 能读回来，因为清单解析现在把第一个空格之前的整段当作校验和；
  更早的版本靠长度猜，这类行会被当成路径。
- **参数化摘要**（`blake2b`、`blake2s`、`blake2b_mac`、`blake2s_mac`、
  `cshake128`、`cshake256`、`kt128`、`kt256`、`kmac128`、`kmac256`）把
  `tsubaki_need_more_args` 定义为 `true`，并带上那一组符号。
  不给参数时，每个都复现名字所承诺的算法，所以不带选项写出的清单仍然有效；
  `tsubaki algo <名字>` 会打印模块接受的 ArgParser 脚本。

`crc32` 既属于校验和，也属于参数化摘要：`--variant` 在目录里的八组 CRC-32 参数中
选一组——`ieee`（默认，也就是 zlib、PKZIP 和以太网用的 CRC-32）、`castagnoli`
（CRC-32C，过去是单独的模块）、`bzip2`、`mpeg2`、`posix`、`jamcrc`、`xfer` 和
`autosar`——而不带参数的 `crc32` 仍是这个模块一直产出的那个校验和，逐字节不变。
清单只记录模块名，不记录开关，所以要把开关一起记下：`-r--variant=castagnoli`
写出的 `# Argument:` 行正是 `verify` 回放的内容。合并前写出的清单头仍是
`# Algorithm: crc32c`，把头改成 `crc32`、再补一行
`# Argument: --variant=castagnoli` 就能读回来。

## Layout / 目录结构

```
hash/       unkeyed digests, one file per provider
mac/        keyed constructions: HMAC, CMAC, KMAC, keyed BLAKE3
include/    the ABI contract header and the shared core headers
src/        the shared cores and the file loop
tests/      the vector checker and its expected-value tables
```

`hash/` 放无密钥摘要，`mac/` 放带密钥的 HMAC、CMAC、KMAC 与 keyed BLAKE3，
`include/` 放 ABI 契约头和公用的核心头，`src/` 放核心实现和文件循环，`tests/` 放
向量检查和它的期望值表。源文件只用扁平 `#include`，也就是 `-Iinclude` 一挂就够，
移动文件不用改包含路径。

## Build / 构建

Needs CMake 3.28 or newer with Ninja, and a C11 compiler.

需要 CMake 3.28 或更新的版本（带 Ninja），以及支持 C11 的编译器。

The presets are just the ones this tree is developed with: `linux-gcc-debug`,
`linux-gcc-release`, and `linux-clang-debug` for a second compiler's opinion
on warnings. The Linux presets pin their compiler by absolute path, so pass
`-DCMAKE_C_COMPILER=/path/to/cc` on the configure line if yours lives
elsewhere. `windows-x86_64-debug` cross-compiles the `.dll` modules from a
POSIX host with `x86_64-w64-mingw32-gcc`. Other systems configure with the
default toolchain; no preset is needed.

If you would rather not build anything, take the binary from the main
repository's [releases page](https://github.com/Lawrence-Charland/Tsubaki-Next/releases):
from 2.3.0 each tarball carries the modules built for the same target under
`providers/`, and the Windows one carries `.dll` files.

预设只保留这个仓库日常用的几个：`linux-gcc-debug`、`linux-gcc-release`，以及换一个
编译器核对告警的 `linux-clang-debug`。Linux 预设用绝对路径固定了编译器，装在别处就在
配置时加 `-DCMAKE_C_COMPILER=/path/to/cc`。`windows-x86_64-debug` 在 POSIX 宿主上用
`x86_64-w64-mingw32-gcc` 交叉编译 `.dll`。其它系统用默认工具链配置即可，不需要预设。

不想自己编译的话，直接去主仓库的[发布页](https://github.com/Lawrence-Charland/Tsubaki-Next/releases)
下载二进制：2.3.0 起每个包都在 `providers/` 里附带按同一目标构建的模块，Windows 包里
是 `.dll`。

```sh
cmake --preset linux-gcc-release
cmake --build --preset linux-gcc-release
ctest --test-dir build/linux-gcc-release --output-on-failure
```

The modules land in `build/linux-gcc-release`, next to a `check_vectors` binary
that hashes the test vectors twice: in one pass and in uneven pieces.

模块直接产出到 `build/linux-gcc-release`，同目录的 `check_vectors` 会把每组测试向量
按整块和碎块各算一遍。

## Use / 使用

```sh
export TSUBAKI_DYNAMIC_PROVIDER_PATHS=$PWD/build/linux-gcc-release
tsubaki --algorithm                       # lists the forty modules
tsubaki sum sm3 .                         # provider name, not a built-in
tsubaki sum hmac_sm3 . -k secret          # keyed provider
tsubaki sum hmac_blake2b . -k secret      # HMAC over the BLAKE2b digest
tsubaki sum kmac128 . -k secret           # SP 800-185 keyed provider
tsubaki sum sm4_cmac . -k 0123456789abcdeffedcba9876543210
tsubaki sum aes_cmac . -k 0123456789abcdeffedcba9876543210
tsubaki sum camellia_cmac . -k <32, 48 or 64 hex chars>
tsubaki sum blake3_keyed . -k <64 hex chars>
tsubaki algo aes_cmac                      # digest width, key format, notes
tsubaki sum kt128 --custom "my tag" .      # customization string
tsubaki sum kmac128 . -k secret --custom "my tag"
tsubaki sum blake2b --length 32 .          # BLAKE2b-256, not a truncation
tsubaki sum blake2b_mac . -k secret --length 32   # BLAKE2b keyed mode
tsubaki sum blake2b --length 32 --salt 000102030405060708090a0b0c0d0e0f \
    --personal 74737562616b692070726f7669646572 .
tsubaki sum crc32 .                        # 8 hex characters, a checksum
tsubaki sum crc32 --variant castagnoli .   # CRC-32C, the former crc32c module
```

A built-in name always wins, so a provider cannot shadow one. From tsubaki
2.4.2 the built-in set gained `sha3_224`, `sha3_384`, `sha512_224` and
`sha512_256` plus the HMACs `hmac_sha512_224` and `hmac_sha512_256`, so six
modules here now collide with it: `sha3_224.so`, `sha3_384.so`,
`sha512_224.so`, `sha512_256.so`, `hmac_sha512_224.so` and
`hmac_sha512_256.so`. tsubaki reports each one as a DPF error on stderr and
skips it, so the six names resolve to the built-in and hash the same value;
manifests written with them keep verifying. On 2.4.1 and older all forty still
load. Remove those modules from the provider directory if the messages are
noise.

内建算法名优先，provider 覆盖不了它们。从 tsubaki 2.4.2 起内建清单多了
`sha3_224`、`sha3_384`、`sha512_224`、`sha512_256` 以及对应的
`hmac_sha512_224`、`hmac_sha512_256`，本目录里有六个模块与它们重名：
`sha3_224.so`、`sha3_384.so`、`sha512_224.so`、`sha512_256.so`、
`hmac_sha512_224.so`、`hmac_sha512_256.so`。tsubaki 会为每个重名模块在 stderr
打一条 DPF 错误并跳过它；这六个名字因此落到内建实现上，摘要值不变，用它们写的清单
照样能验证。2.4.1 及更早的版本上四十个模块仍然全部可用。嫌消息杂就把这六个模块从
目录里删掉。

Six providers take a binary key. The ABI hands the key over as a byte string
with an explicit length -- `tsubaki_check_key(key, length)` and
`tsubaki_checksum_file(path, key, length)` -- so a NUL inside a key is no longer
truncated. Each of them accepts either spelling: the hex text that can be
pasted onto a command line, or the raw bytes themselves, which is what `-K` is
for. `blake3_keyed` takes 32 bytes (64 hex characters), `sm4_cmac` and
`seed_cmac` take 16 bytes (32 characters), and `aes_cmac`, `camellia_cmac` and
`aria_cmac` take 16, 24 or 32 bytes (32, 48 or 64 characters). For the last
three, a 32-byte raw key made only of hex digits is read as a 16-byte hex key;
spell it out as 48 hex characters if that collision matters.

`blake2b_mac` and `blake2s_mac` are BLAKE2's own keyed mode, not HMAC: the key
is 1-64 or 1-32 bytes taken exactly as given, the same spelling the built-ins
`blake2b512_mac` and `blake2s256_mac` use. They add the parameter block the
built-ins keep fixed, so `--length`, `--salt` and `--personal` work with a key.

`blake2b_mac` 和 `blake2s_mac` 是 BLAKE2 自带的带密钥模式，不是 HMAC：密钥就是
1-64 或 1-32 字节的原样字节，写法和内建的 `blake2b512_mac`、`blake2s256_mac`
一致。它们把内建固定住的那组参数开放出来，所以带密钥也能用 `--length`、
`--salt`、`--personal`。

有六个 provider 的密钥是二进制。ABI 把密钥当字节串传，长度单独给出——
`tsubaki_check_key(key, length)`，以及对应的
`tsubaki_checksum_file(path, key, length)`——所以密钥里的 NUL 不再被截断。这六个
两种写法都收：能直接贴在命令行上的 hex 文本，或者原始字节（用 `-K` 指定文件）。
`blake3_keyed` 要 32 字节（64 个 hex 字符）；`sm4_cmac`、`seed_cmac` 要 16 字节
（32 个字符）；`aes_cmac`、`camellia_cmac`、`aria_cmac` 要 16、24 或 32 字节
（32、48 或 64 个字符）。后三个有个例外：如果 32 字节的原始密钥恰好全部是 hex
字符，它会被当成 16 字节的 hex 密钥；真在意的话就写成 48 个 hex 字符。
`kmac128`、`kmac256` 和几个 HMAC provider 则直接用密钥文本。

Every module is compiled against
[`include/provider_abi.h`](./include/provider_abi.h), a C copy of tsubaki's
contract: the ABI version, two required symbols, an optional key pair, plus an
optional `tsubaki_algo_info`; lowercase hex of at least 32 characters; the module name
is an identifier, not a promise about which parameters a run used. Every
module here exports the optional symbol, so `tsubaki algo` has something to
print. The key is passed with an explicit length, so a module built against the
older two-argument `tsubaki_check_key()` has to be rebuilt. The `Source:` line
in that output is tsubaki's own -- `built-in` or the module path -- and is not
part of what a module returns.

每个模块都对着
[`include/provider_abi.h`](./include/provider_abi.h) 编译，那是 tsubaki 契约的 C
版本：ABI 版本号、两个必需的符号、一组可选的密钥符号，外加一个可选的
`tsubaki_algo_info`，
至少 32 个字符的小写十六进制；模块名只是标识符，不替这一次运行的参数作保证。本目录
的模块全都导出了那个可选符号，所以 `tsubaki algo` 有东西可打。
密钥带长度传递，所以按旧的单参数 `tsubaki_check_key()` 编译的模块必须重编译。
输出里的 `Source:` 那一行是 tsubaki 自己加的——内建显示 `built-in`，动态模块显示
`.so` 路径——不属于模块返回的内容。

A provider crosses the ABI with plain data only: `const char *` arguments it may
read, and a `tsubaki_checksum_result` returned by value whose digest buffer
belongs to the caller. Nothing is allocated on one side and freed on the other,
so a `-fPIC` C shared object for the same architecture is enough; it does not
have to share the host's standard library, but it must be self-contained and
match the host's glibc generation.

provider 跨 ABI 走的只有纯数据：只能读的 `const char *` 参数，以及一个按值返回、
摘要缓冲归调用方所有的 `tsubaki_checksum_result`。不会出现一边分配、另一边释放的
情况，所以只要是一个同架构的 `-fPIC` C 动态库就够了；它不必和宿主共用同一套标准库，
但必须自包含，并匹配宿主的 glibc 版本。

## Inner monologue / 内心 OS

The code here was written by DeepSeek against the Tsubaki DPF ABI; I
picked the algorithms, and checked every test vector and every bug at a block
boundary myself. Not much of a cryptographer, so slow and careful is the only
way I know. The repository exists to widen what Tsubaki can hash a little, and
to see how much this ABI can actually hold — more than I expected. More
algorithms that fit it will keep coming.

这个仓库的代码是“大肥鱼”（DeepSeek）照着 Tsubaki DPF 的 ABI 写的，算法是我挑的，
测试向量和边界上的坑也是我逐个核的，但本人实力确实不足以支持从头到尾实现所有算法。
写它的主要目的，是把 Tsubaki 的算法支持范围拓宽，看看这套 ABI 究竟能装下多少东西。
事实证明，能装的比想象中多。本仓库会持续更新更多适配这套 ABI 的算法，敬请关注！

## License / 许可

GPL-2.0-only, see [COPYING](./COPYING).

GPL-2.0-only，见 [COPYING](./COPYING)。
