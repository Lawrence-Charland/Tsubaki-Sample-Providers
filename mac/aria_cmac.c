/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: ARIA-CMAC (keyed, 16-byte tag). */

#define CMAC_NAME "aria_cmac"
#define CMAC_INFO "Digest:     16 bytes\nKey:        32/48/64 hex or 16/24/32 raw bytes\nNote:       ARIA-CMAC (RFC 5794, SP 800-38B). The key may be 32, 48 or 64 hex\n            characters, or 16, 24 or 32 raw bytes.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."
#define CMAC_CTX aria_ctx
#define CMAC_INIT aria_init
#define CMAC_ENCRYPT aria_encrypt
#define CMAC_KEY_VARIABLE 1

#include "aria_core.h"
#include "cmac_module.inc"
