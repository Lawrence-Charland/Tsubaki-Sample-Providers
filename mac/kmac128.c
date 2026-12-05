/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: kmac128 (NIST SP 800-185). */

#define KMAC_RATE 168
#define KMAC_OUT_LEN 32
#define KMAC_NAME "kmac128"
#define KMAC_INFO "Digest:     32 bytes\nKey:        any length\nNote:       KMAC128 (SP 800-185). Use --custom for the customization string;\n            without it the string is empty, which is plain KMAC128.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "kmac_module.inc"
