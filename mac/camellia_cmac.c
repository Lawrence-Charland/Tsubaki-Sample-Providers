/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: Camellia-CMAC (keyed, 16-byte tag). */

#define CMAC_NAME "camellia_cmac"
#define CMAC_INFO "Digest:     16 bytes\nKey:        32/48/64 hex or 16/24/32 raw bytes\nNote:       Camellia-CMAC (RFC 3713, SP 800-38B). The key may be 32, 48 or 64\n            hex characters, or 16, 24 or 32 raw bytes.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."
#define CMAC_CTX camellia_ctx
#define CMAC_INIT camellia_init
#define CMAC_ENCRYPT camellia_encrypt
#define CMAC_KEY_VARIABLE 1

#include "camellia_core.h"
#include "cmac_module.inc"
