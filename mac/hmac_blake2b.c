/* SPDX-License-Identifier: GPL-2.0-only */

/* tsubaki dynamic provider: hmac_blake2b. */

#define B2_IS64 1
#define B2_NAME "hmac_blake2b"
#define B2_INFO "Digest:     64 bytes\nKey:        any length\nNote:       HMAC-BLAKE2b (RFC 2104 over the RFC 7693 digest).\n            Not the same construction as blake2b512_mac, which is BLAKE2b's\n            own keyed mode.\n            Part of tsubaki-providers:\n            https://github.com/Lawrence-Charland/Tsubaki-Sample-Providers."

#include "hmac_blake2_module.inc"
