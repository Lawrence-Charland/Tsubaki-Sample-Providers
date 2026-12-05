/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: blake2s_mac. */

#define B2_IS64 0
#define B2_KEYED 1
#define B2_DEFAULT_OUT 32
#define B2_MAX_OUT 32
#define B2_NAME "blake2s_mac"
#define B2_INFO "Digest:     32 bytes by default, 1 to 32 with --length\nKey:        1-32 bytes\nNote:       BLAKE2s keyed mode (RFC 7693) with salt and personalization as\n            parameters. The built-in blake2s256_mac is the same construction\n            with those fixed to their defaults; HMAC-BLAKE2s is another one.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "blake2_module.inc"
