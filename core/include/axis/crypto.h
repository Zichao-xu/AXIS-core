// AXIS handshake primitives (D003): X25519, ML-KEM-768, SHA3-256 / HMAC / HKDF, randomness.
#pragma once
#include <stddef.h>
#include <stdint.h>

#define AXIS_X25519_LEN 32
#define AXIS_MLKEM_PK_LEN 1184 // ML-KEM-768
#define AXIS_MLKEM_SK_LEN 2400
#define AXIS_MLKEM_CT_LEN 1088
#define AXIS_MLKEM_SS_LEN 32
#define AXIS_HASH_LEN 32 // SHA3-256

// OS randomness (getentropy); 0 on success.
int axis_randombytes(uint8_t *out, size_t len);
// Zeroes memory in a way the compiler may not drop.
void axis_wipe(void *p, size_t len);
// Constant-time comparison; 0 if equal.
int axis_ct_compare(const void *a, const void *b, size_t len);

// X25519. Returns -1 (and an all-zero out) when the result is all zero, i.e. the peer
// point has low order; callers must treat that as a failed handshake.
int axis_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
int axis_x25519_base(uint8_t pub[32], const uint8_t priv[32]);

// ML-KEM-768 (FIPS 203). 0 on success.
int axis_mlkem_keypair(uint8_t pk[AXIS_MLKEM_PK_LEN], uint8_t sk[AXIS_MLKEM_SK_LEN]);
int axis_mlkem_encaps(uint8_t ct[AXIS_MLKEM_CT_LEN], uint8_t ss[AXIS_MLKEM_SS_LEN], const uint8_t pk[AXIS_MLKEM_PK_LEN]);
int axis_mlkem_decaps(uint8_t ss[AXIS_MLKEM_SS_LEN], const uint8_t ct[AXIS_MLKEM_CT_LEN], const uint8_t sk[AXIS_MLKEM_SK_LEN]);

// SHA3-256 / HMAC-SHA3-256 over the concatenation a || b (b may be NULL with blen 0).
// Total input is bounded (handshake-sized: a few KB); larger inputs abort.
void axis_hash(uint8_t out[AXIS_HASH_LEN], const void *a, size_t alen, const void *b, size_t blen);
void axis_hmac(uint8_t out[AXIS_HASH_LEN], const uint8_t *key, size_t keylen, const void *a, size_t alen, const void *b,
               size_t blen);
// Noise-style HKDF with HMAC-SHA3-256: n outputs (1..3) from chaining key ck and input.
void axis_kdf(uint8_t *out1, uint8_t *out2, uint8_t *out3, const uint8_t ck[AXIS_HASH_LEN], const uint8_t *in, size_t inlen);
