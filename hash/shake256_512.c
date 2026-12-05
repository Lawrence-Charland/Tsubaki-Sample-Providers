/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: shake256_512. */

#define SPONGE_RATE 136
#define SPONGE_OUT_LEN 64
#define SPONGE_DOMAIN 0x1f
#define SPONGE_ROUNDS 24
#define SPONGE_NAME "shake256_512"
#define SPONGE_INFO "Digest:     64 bytes\nKey:        none\nNote:       SHAKE256 truncated to 64 bytes (FIPS 202). The XOF itself is\n            longer; the name fixes the length.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "sponge_module.inc"
