/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: keccak256. */

#define SPONGE_RATE 136
#define SPONGE_OUT_LEN 32
#define SPONGE_DOMAIN 0x01
#define SPONGE_ROUNDS 24
#define SPONGE_NAME "keccak256"
#define SPONGE_INFO "Digest:     32 bytes\nKey:        none\nNote:       Keccak-256 with the original 0x01 padding, the one Ethereum uses.\n            Not SHA3-256.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "sponge_module.inc"
