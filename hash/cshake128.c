/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: cshake128 (NIST SP 800-185). */

#define CSHAKE_RATE 168
#define CSHAKE_DEFAULT_OUT 32
#define CSHAKE_NAME "cshake128"
#define CSHAKE_INFO "Digest:     32 bytes by default, 1 to 128 with --length\nKey:        none\nNote:       cSHAKE128 (SP 800-185) with --custom as the customization string.\n            With --custom absent this is SHAKE128 at the same length.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "cshake_module.inc"
