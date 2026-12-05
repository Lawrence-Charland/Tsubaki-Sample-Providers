/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: kt256 (RFC 9861). */

#define KT_RATE 136
#define KT_CV_LEN 64
#define KT_OUT_LEN 64
#define KT_NAME "kt256"
#define KT_INFO "Digest:     64 bytes\nKey:        none\nNote:       KT256 (RFC 9861). Tree hashing over TurboSHAKE256. Use --custom for\n            the customization string; without it the string is empty.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "kt_module.inc"
