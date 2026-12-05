/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: kmac256 (NIST SP 800-185). */

#define KMAC_RATE 136
#define KMAC_OUT_LEN 64
#define KMAC_NAME "kmac256"
#define KMAC_INFO "Digest:     32 bytes\nKey:        any length\nNote:       KMAC256 (SP 800-185). Use --custom for the customization string;\n            without it the string is empty, which is plain KMAC256.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "kmac_module.inc"
