/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: turboshake256_512. */

#define SPONGE_RATE 136
#define SPONGE_OUT_LEN 64
#define SPONGE_DOMAIN 0x1f
#define SPONGE_ROUNDS 12
#define SPONGE_NAME "turboshake256_512"
#define SPONGE_INFO "Digest:     64 bytes\nKey:        none\nNote:       TurboSHAKE256 truncated to 64 bytes (RFC 9861). Keccak-p with 12\n            rounds instead of 24.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "sponge_module.inc"
