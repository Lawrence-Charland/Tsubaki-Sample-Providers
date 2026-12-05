/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: keccak512. */

#define SPONGE_RATE 72
#define SPONGE_OUT_LEN 64
#define SPONGE_DOMAIN 0x01
#define SPONGE_ROUNDS 24
#define SPONGE_NAME "keccak512"
#define SPONGE_INFO "Digest:     64 bytes\nKey:        none\nNote:       Keccak-512 with the original 0x01 padding. Not SHA3-512.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "sponge_module.inc"
