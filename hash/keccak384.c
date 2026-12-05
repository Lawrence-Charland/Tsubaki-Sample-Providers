/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: keccak384. */

#define SPONGE_RATE 104
#define SPONGE_OUT_LEN 48
#define SPONGE_DOMAIN 0x01
#define SPONGE_ROUNDS 24
#define SPONGE_NAME "keccak384"
#define SPONGE_INFO "Digest:     48 bytes\nKey:        none\nNote:       Keccak-384 with the original 0x01 padding. Not SHA3-384.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "sponge_module.inc"
