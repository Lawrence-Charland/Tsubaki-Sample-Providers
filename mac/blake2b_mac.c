/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: blake2b_mac. */

#define B2_IS64 1
#define B2_KEYED 1
#define B2_DEFAULT_OUT 64
#define B2_MAX_OUT 64
#define B2_NAME "blake2b_mac"
#define B2_INFO "Digest:     64 bytes by default, 1 to 64 with --length\nKey:        1-64 bytes\nNote:       BLAKE2b keyed mode (RFC 7693) with salt and personalization as\n            parameters. The built-in blake2b512_mac is the same construction\n            with those fixed to their defaults; HMAC-BLAKE2b is another one.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "blake2_module.inc"
