/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: blake2s. */

#define B2_IS64 0
#define B2_KEYED 0
#define B2_DEFAULT_OUT 32
#define B2_MAX_OUT 32
#define B2_NAME "blake2s"
#define B2_INFO "Digest:     32 bytes by default, 1 to 32 with --length\nKey:        none (use blake2s256_mac for the built-in keyed mode, or\n            blake2s_mac for the keyed mode with these parameters)\nNote:       BLAKE2s (RFC 7693) with salt and personalization as parameters.\n            With the defaults this is BLAKE2s-256.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "blake2_module.inc"
