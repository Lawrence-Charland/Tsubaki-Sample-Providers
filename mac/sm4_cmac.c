/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: SM4-CMAC (keyed, 16-byte tag). */

#define CMAC_NAME "sm4_cmac"
#define CMAC_INFO "Digest:     16 bytes\nKey:        32 hex chars or 16 raw bytes\nNote:       SM4-CMAC (GB/T 32907-2016, SP 800-38B). The 16-byte key can be\n            given as 32 hex characters or as 16 raw bytes.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."
#define CMAC_CTX sm4_ctx
#define CMAC_INIT sm4_init
#define CMAC_ENCRYPT sm4_encrypt
#define CMAC_KEY_VARIABLE 0
#define CMAC_KEY_LEN 16

#include "sm4_core.h"
#include "cmac_module.inc"
