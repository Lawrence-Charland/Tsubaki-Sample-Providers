/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: hmac_blake2s. */

#define B2_IS64 0
#define B2_NAME "hmac_blake2s"
#define B2_INFO "Digest:     32 bytes\nKey:        any length\nNote:       HMAC-BLAKE2s (RFC 2104 over the RFC 7693 digest).\n            Not the same construction as blake2s256_mac, which is BLAKE2s's\n            own keyed mode.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "hmac_blake2_module.inc"
