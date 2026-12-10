// ML-KEM-768 and SHA3-256 for the handshake (D003), from mlkem-native v2.1.0 built as one
// compilation unit (third_party/mlkem-native), plus HMAC / HKDF and OS randomness.
#define MLK_CONFIG_FILE "mlkem_config.h" // found via -Isrc
#include "../../third_party/mlkem-native/mlkem/mlkem_native.c"

#include <stdlib.h>
#include <string.h>
#if defined(__APPLE__)
#include <sys/random.h>
#endif
#include <unistd.h>

#include "axis/crypto.h"

#ifdef AXIS_TEST_RNG
int (*axis_test_rng)(uint8_t *out, size_t len); // test vectors only: deterministic randomness
#endif

int axis_randombytes(uint8_t *out, size_t len) {
#ifdef AXIS_TEST_RNG
    if (axis_test_rng) return axis_test_rng(out, len);
#endif
    while (len) {
        size_t n = len > 256 ? 256 : len; // getentropy limit
        if (getentropy(out, n)) return -1;
        out += n, len -= n;
    }
    return 0;
}

void axis_wipe(void *p, size_t len) {
    volatile uint8_t *v = p;
    while (len--) *v++ = 0;
}

int axis_ct_compare(const void *a, const void *b, size_t len) {
    const uint8_t *x = a, *y = b;
    uint8_t d = 0;
    for (size_t i = 0; i < len; i++) d |= x[i] ^ y[i];
    return d != 0;
}

int axis_mlkem_keypair(uint8_t pk[AXIS_MLKEM_PK_LEN], uint8_t sk[AXIS_MLKEM_SK_LEN]) {
    return axis_mlk_keypair(pk, sk);
}
int axis_mlkem_encaps(uint8_t ct[AXIS_MLKEM_CT_LEN], uint8_t ss[AXIS_MLKEM_SS_LEN], const uint8_t pk[AXIS_MLKEM_PK_LEN]) {
    return axis_mlk_enc(ct, ss, pk);
}
int axis_mlkem_decaps(uint8_t ss[AXIS_MLKEM_SS_LEN], const uint8_t ct[AXIS_MLKEM_CT_LEN], const uint8_t sk[AXIS_MLKEM_SK_LEN]) {
    return axis_mlk_dec(ss, ct, sk);
}

#define CAT_MAX 2048
#define SHA3_256_RATE 136

void axis_hash(uint8_t out[AXIS_HASH_LEN], const void *a, size_t alen, const void *b, size_t blen) {
    uint8_t buf[CAT_MAX];
    if (alen + blen > sizeof buf) abort();
    if (alen) memcpy(buf, a, alen);
    if (blen) memcpy(buf + alen, b, blen);
    axis_mlk_sha3_256(out, buf, alen + blen);
    axis_wipe(buf, alen + blen);
}

void axis_hmac(uint8_t out[AXIS_HASH_LEN], const uint8_t *key, size_t keylen, const void *a, size_t alen, const void *b,
               size_t blen) {
    uint8_t k[SHA3_256_RATE] = {0}, buf[CAT_MAX], inner[AXIS_HASH_LEN];
    if (keylen > SHA3_256_RATE) axis_hash(k, key, keylen, NULL, 0);
    else memcpy(k, key, keylen);
    if (SHA3_256_RATE + alen + blen > sizeof buf) abort();
    for (int i = 0; i < SHA3_256_RATE; i++) buf[i] = k[i] ^ 0x36;
    if (alen) memcpy(buf + SHA3_256_RATE, a, alen);
    if (blen) memcpy(buf + SHA3_256_RATE + alen, b, blen);
    axis_mlk_sha3_256(inner, buf, SHA3_256_RATE + alen + blen);
    for (int i = 0; i < SHA3_256_RATE; i++) buf[i] = k[i] ^ 0x5c;
    memcpy(buf + SHA3_256_RATE, inner, AXIS_HASH_LEN);
    axis_mlk_sha3_256(out, buf, SHA3_256_RATE + AXIS_HASH_LEN);
    axis_wipe(k, sizeof k), axis_wipe(buf, sizeof buf), axis_wipe(inner, sizeof inner);
}

// Noise HKDF: temp = HMAC(ck, in); o1 = HMAC(temp, 0x01); o2 = HMAC(temp, o1 || 0x02); ...
void axis_kdf(uint8_t *o1, uint8_t *o2, uint8_t *o3, const uint8_t ck[AXIS_HASH_LEN], const uint8_t *in, size_t inlen) {
    uint8_t t[AXIS_HASH_LEN], prev[AXIS_HASH_LEN], c;
    axis_hmac(t, ck, AXIS_HASH_LEN, in, inlen, NULL, 0);
    c = 1;
    axis_hmac(prev, t, AXIS_HASH_LEN, &c, 1, NULL, 0);
    if (o1) memcpy(o1, prev, AXIS_HASH_LEN);
    if (o2) {
        c = 2;
        axis_hmac(prev, t, AXIS_HASH_LEN, prev, AXIS_HASH_LEN, &c, 1);
        memcpy(o2, prev, AXIS_HASH_LEN);
        if (o3) {
            c = 3;
            axis_hmac(prev, t, AXIS_HASH_LEN, prev, AXIS_HASH_LEN, &c, 1);
            memcpy(o3, prev, AXIS_HASH_LEN);
        }
    }
    axis_wipe(t, sizeof t), axis_wipe(prev, sizeof prev);
}
