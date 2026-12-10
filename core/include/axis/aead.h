// AXIS AEAD: AES-256-GCM (D001), direct-call, per-key precomputation.
//
// An axis_aead holds one key's precomputed state. It is NOT safe to use one object from
// several threads at once (the GHASH accumulator lives inside it); give each worker its
// own copy (axis_aead_init with the same key, or axis_aead_copy).
//
// Nonce: 96 bits = 32 zero bits || 64-bit counter, little-endian (WireGuard layout).
// The caller guarantees a counter is never reused under one key.
#pragma once
#include <stddef.h>
#include <stdint.h>

#define AXIS_KEY_LEN 32
#define AXIS_TAG_LEN 16

typedef struct axis_aead {
    _Alignas(16) uint8_t opaque[640];
} axis_aead;

int axis_aead_init(axis_aead *a, const uint8_t key[AXIS_KEY_LEN]); // 0 on success
int axis_aead_copy(axis_aead *dst, const axis_aead *src);           // 0 on success
void axis_aead_wipe(axis_aead *a);                                  // zeroes and releases

void axis_aead_seal(axis_aead *a, uint64_t counter, const uint8_t *ad, size_t adlen, uint8_t *out,
                    const uint8_t *in, size_t len, uint8_t tag[AXIS_TAG_LEN]);
// Returns 0 and writes plaintext on success. On failure returns -1 and zeroes out[0..len).
// in and out may be the same buffer.
int axis_aead_open(axis_aead *a, uint64_t counter, const uint8_t *ad, size_t adlen, uint8_t *out,
                   const uint8_t *in, size_t len, const uint8_t tag[AXIS_TAG_LEN]);

const char *axis_aead_impl(void); // e.g. "aarch64-pmull", "openssl-evp"
