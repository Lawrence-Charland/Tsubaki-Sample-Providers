/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: turboshake128_256. */

#define SPONGE_RATE 168
#define SPONGE_OUT_LEN 32
#define SPONGE_DOMAIN 0x1f
#define SPONGE_ROUNDS 12
#define SPONGE_NAME "turboshake128_256"
#define SPONGE_INFO "Digest:     32 bytes\nKey:        none\nNote:       TurboSHAKE128 truncated to 32 bytes (RFC 9861). Keccak-p with 12\n            rounds instead of 24.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "sponge_module.inc"
