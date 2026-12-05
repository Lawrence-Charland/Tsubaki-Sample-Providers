/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: SEED-CMAC (keyed, 16-byte tag). */

#define CMAC_NAME "seed_cmac"
#define CMAC_INFO "Digest:     16 bytes\nKey:        32 hex chars or 16 raw bytes\nNote:       SEED-CMAC (RFC 4269, SP 800-38B). The 16-byte key can be given as\n            32 hex characters or as 16 raw bytes.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."
#define CMAC_CTX seed_ctx
#define CMAC_INIT seed_init
#define CMAC_ENCRYPT seed_encrypt
#define CMAC_KEY_VARIABLE 0
#define CMAC_KEY_LEN 16

#include "seed_core.h"
#include "cmac_module.inc"
