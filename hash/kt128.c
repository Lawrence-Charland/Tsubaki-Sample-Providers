/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: kt128 (RFC 9861). */

#define KT_RATE 168
#define KT_CV_LEN 32
#define KT_OUT_LEN 32
#define KT_NAME "kt128"
#define KT_INFO "Digest:     32 bytes\nKey:        none\nNote:       KT128, formerly KangarooTwelve (RFC 9861). Tree hashing over\n            TurboSHAKE128. Use --custom for the customization string;\n            without it the string is empty.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "kt_module.inc"
