/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: sha3_384. */

#define SPONGE_RATE 104
#define SPONGE_OUT_LEN 48
#define SPONGE_DOMAIN 0x06
#define SPONGE_ROUNDS 24
#define SPONGE_NAME "sha3_384"
#define SPONGE_INFO "Digest:     48 bytes\nKey:        none\nNote:       SHA3-384 (FIPS 202). A sponge, unrelated to SHA-2's Merkle-Damgard\n            design.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "sponge_module.inc"
