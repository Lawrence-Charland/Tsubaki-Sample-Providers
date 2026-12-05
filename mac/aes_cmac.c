/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: AES-CMAC (keyed, 16-byte tag). */

#define CMAC_NAME "aes_cmac"
#define CMAC_INFO "Digest:     16 bytes\nKey:        32/48/64 hex or 16/24/32 raw bytes\nNote:       AES-CMAC (FIPS 197, SP 800-38B). The key may be 32, 48 or 64 hex\n            characters, or 16, 24 or 32 raw bytes.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."
#define CMAC_CTX aes_ctx
#define CMAC_INIT aes_init
#define CMAC_ENCRYPT aes_encrypt
#define CMAC_KEY_VARIABLE 1

#include "aes_core.h"
#include "cmac_module.inc"
