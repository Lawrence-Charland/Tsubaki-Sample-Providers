/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: cshake256 (NIST SP 800-185). */

#define CSHAKE_RATE 136
#define CSHAKE_DEFAULT_OUT 64
#define CSHAKE_NAME "cshake256"
#define CSHAKE_INFO "Digest:     64 bytes by default, 1 to 128 with --length\nKey:        none\nNote:       cSHAKE256 (SP 800-185) with --custom as the customization string.\n            With --custom absent this is SHAKE256 at the same length.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "cshake_module.inc"
