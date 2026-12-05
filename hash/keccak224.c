/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: keccak224. */

#define SPONGE_RATE 144
#define SPONGE_OUT_LEN 28
#define SPONGE_DOMAIN 0x01
#define SPONGE_ROUNDS 24
#define SPONGE_NAME "keccak224"
#define SPONGE_INFO "Digest:     28 bytes\nKey:        none\nNote:       Keccak-224 with the original 0x01 padding, as used before FIPS\n            202. Not SHA3-224.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "sponge_module.inc"
