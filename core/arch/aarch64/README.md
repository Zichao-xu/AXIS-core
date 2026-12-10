# AArch64 AES-256-GCM assembly kernels

These generated files come from the OpenSSL 3.5.0 perlasm sources at tag `openssl-3.5.0`.

- `crypto/modes/asm/aes-gcm-armv8_64.pl` generates `aes-gcm-armv8_64-{linux64,ios64}.S`, the interleaved AES-CTR and GHASH kernel for complete blocks.
- `crypto/modes/asm/ghashv8-armx.pl` generates `ghashv8-armx-*.S` with `gcm_init_v8` and `gcm_ghash_v8`.
- `crypto/aes/asm/aesv8-armx.pl` generates `aesv8-armx-*.S` with `aes_v8_set_encrypt_key` and `aes_v8_encrypt`.
- `arm_arch.h` is copied unchanged.

Regenerate the files from their perlasm sources using `perl <source>.pl linux64|ios64 <output>.S`.

## Upstream notices

The generated assembly is distributed under the accompanying [Apache License 2.0](LICENSE).

- `aesv8-armx.pl` and `ghashv8-armx.pl`. Copyright 2014–2025 The OpenSSL Project Authors. All rights reserved. Written by Andy Polyakov for the OpenSSL project.
- `aes-gcm-armv8_64.pl`. Copyright 2019–2025 The OpenSSL Project Authors. All rights reserved. Written by Fangming Fang for the OpenSSL project and derived from AArch64cryptolib, originally written by Samuel Lee.

AXIS uses the kernels for complete blocks. [The AArch64 AES-GCM driver](../../src/aead_aarch64.c) handles the per-packet nonce, associated data, partial blocks, length block, and tag computation and verification. On the OpenWrt test target, bypassing EVP yielded 2.5 times the small-packet rate and a 23% large-packet improvement in experiment E009.

The kernels use OpenSSL's internal calling convention. The GHASH accumulator Xi is followed by H and the H powers table, and lengths passed to the block kernel are expressed in bits. Rerun the [comparison tests](../../tests/) after updating the upstream version.
