/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: blake2b. */

#define B2_IS64 1
#define B2_KEYED 0
#define B2_DEFAULT_OUT 64
#define B2_MAX_OUT 64
#define B2_NAME "blake2b"
#define B2_INFO "Digest:     64 bytes by default, 1 to 64 with --length\nKey:        none (use blake2b512_mac for the built-in keyed mode, or\n            blake2b_mac for the keyed mode with these parameters)\nNote:       BLAKE2b (RFC 7693) with salt and personalization as parameters.\n            With the defaults this is BLAKE2b-512; --length 32 gives\n            BLAKE2b-256, which is a different digest, not a truncation.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "blake2_module.inc"
