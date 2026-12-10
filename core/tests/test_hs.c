// Handshake v1 tests (D003): RFC 7748 vectors, OpenSSL interop for every primitive (with
// -DAXIS_TEST_OPENSSL), handshake round trip, failure cases, and timing.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "axis/dataplane.h"
#include "axis/handshake.h"

#ifdef AXIS_TEST_OPENSSL
#include <openssl/evp.h>
#include <openssl/hmac.h>
#endif

static int fails;
#define CHECK(c)                                                                                  \
    do {                                                                                          \
        if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } \
    } while (0)

static void unhex(uint8_t *o, const char *h) {
    for (size_t i = 0; h[2 * i]; i++) sscanf(h + 2 * i, "%2hhx", &o[i]);
}

static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec * 1e-6;
}

static void test_rfc7748(void) {
    uint8_t k[32], u[32], out[32], exp[32];
    unhex(k, "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    unhex(u, "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    unhex(exp, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    CHECK(axis_x25519(out, k, u) == 0 && !memcmp(out, exp, 32));
    uint8_t a[32], b[32], ap[32], bp[32], s1[32], s2[32];
    unhex(a, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    unhex(b, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    axis_x25519_base(ap, a), axis_x25519_base(bp, b);
    unhex(exp, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    CHECK(!memcmp(ap, exp, 32));
    unhex(exp, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    CHECK(!memcmp(bp, exp, 32));
    axis_x25519(s1, a, bp), axis_x25519(s2, b, ap);
    unhex(exp, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    CHECK(!memcmp(s1, exp, 32) && !memcmp(s2, exp, 32));
    // low-order point (0) must be rejected
    memset(u, 0, 32);
    CHECK(axis_x25519(out, a, u) == -1);
}

#ifdef AXIS_TEST_OPENSSL
static void test_openssl(void) {
    // X25519 against OpenSSL, 200 random pairs
    for (int i = 0; i < 200; i++) {
        uint8_t a[32], b[32], bp[32], mine[32], theirs[32];
        size_t l = 32;
        axis_randombytes(a, 32), axis_randombytes(b, 32);
        axis_x25519_base(bp, b);
        axis_x25519(mine, a, bp);
        EVP_PKEY *ka = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, a, 32), *kb = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, bp, 32);
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(ka, NULL);
        EVP_PKEY_derive_init(c), EVP_PKEY_derive_set_peer(c, kb), EVP_PKEY_derive(c, theirs, &l);
        CHECK(!memcmp(mine, theirs, 32));
        uint8_t pub_ssl[32];
        l = 32;
        EVP_PKEY_get_raw_public_key(ka, pub_ssl, &l);
        uint8_t pub_mine[32];
        axis_x25519_base(pub_mine, a);
        CHECK(!memcmp(pub_ssl, pub_mine, 32));
        EVP_PKEY_CTX_free(c), EVP_PKEY_free(ka), EVP_PKEY_free(kb);
    }
    // ML-KEM-768 both directions, 50 rounds each (OpenSSL >= 3.5 only)
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    for (int i = 0; i < 50; i++) {
        // OpenSSL key, our encaps, OpenSSL decaps
        EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
        uint8_t pk[AXIS_MLKEM_PK_LEN], ct[AXIS_MLKEM_CT_LEN], ss1[32], ss2[32];
        size_t pl = sizeof pk, cl = sizeof ct, sl = 32;
        CHECK(k && EVP_PKEY_get_raw_public_key(k, pk, &pl) == 1 && pl == sizeof pk);
        CHECK(axis_mlkem_encaps(ct, ss1, pk) == 0);
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
        CHECK(EVP_PKEY_decapsulate_init(c, NULL) == 1 && EVP_PKEY_decapsulate(c, ss2, &sl, ct, sizeof ct) == 1);
        CHECK(!memcmp(ss1, ss2, 32));
        EVP_PKEY_CTX_free(c), EVP_PKEY_free(k);
        // our key, OpenSSL encaps, our decaps
        uint8_t sk[AXIS_MLKEM_SK_LEN];
        CHECK(axis_mlkem_keypair(pk, sk) == 0);
        k = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-768", NULL, pk, sizeof pk);
        c = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
        sl = 32;
        CHECK(k && c && EVP_PKEY_encapsulate_init(c, NULL) == 1 && EVP_PKEY_encapsulate(c, ct, &cl, ss1, &sl) == 1);
        CHECK(axis_mlkem_decaps(ss2, ct, sk) == 0 && !memcmp(ss1, ss2, 32));
        EVP_PKEY_CTX_free(c), EVP_PKEY_free(k);
    }
#else
    printf("  ML-KEM-768 vs OpenSSL: skipped (OpenSSL < 3.5 has no ML-KEM)\n");
#endif
    // SHA3-256 and HMAC-SHA3-256
    static uint8_t m[1500];
    axis_randombytes(m, sizeof m);
    for (size_t len = 0; len <= 1500; len += 1 + len / 3) {
        uint8_t a[32], b[32], key[200];
        unsigned bl = 32;
        axis_hash(a, m, len / 2, m + len / 2, len - len / 2);
        EVP_Digest(m, len, b, &bl, EVP_sha3_256(), NULL);
        CHECK(!memcmp(a, b, 32));
        size_t kl = len % 200;
        axis_randombytes(key, sizeof key);
        axis_hmac(a, key, kl, m, len / 3, m + len / 3, len - len / 3);
        HMAC(EVP_sha3_256(), key, (int)kl, m, len, b, &bl);
        CHECK(!memcmp(a, b, 32));
    }
}
#endif

static axis_identity I, R;
static axis_peer iR, rI; // I's config for R, R's config for I
static axis_biscuits B;

static void pair(const uint8_t *psk_i, const uint8_t *psk_r) {
    axis_identity_generate(&I), axis_identity_generate(&R);
    CHECK(axis_peer_init(&iR, &I, R.pub, psk_i) == 0 && axis_peer_init(&rI, &R, I.pub, psk_r) == 0);
    memset(&B, 0, sizeof B);
    axis_biscuits_rotate(&B, 1);
}

static void remac(uint8_t *m, size_t mac1) { // recompute mac1 (keyed by R's public key) after a tamper
    uint8_t k[32], t[32];
    axis_hash(k, "mac1----", 8, R.pub, 32);
    axis_hmac(t, k, 32, m, mac1, NULL, 0);
    memcpy(m + mac1, t, 16);
}

// full three-message run; flip one bit at byte `pos` of message `which` (0 = none).
// Returns 0 when both sides finish with matching keys, else the first failing code.
static int run3(int which, size_t pos, axis_session_keys *ki, axis_session_keys *kr) {
    uint8_t m1[AXIS_HS1_LEN], m2[AXIS_HS2_LEN], m3[AXIS_HS3_LEN];
    int rc;
    if ((rc = axis_hs1_create(&iR, 0x11111111, m1))) return rc;
    if (which == 1) m1[pos] ^= 1, remac(m1, AXIS_HS1_MAC1);
    if ((rc = axis_hs2_create(&R, &B, 0x22222222, m1, sizeof m1, m2))) return rc;
    if (which == 2) m2[pos] ^= 1, remac(m2, AXIS_HS2_MAC1);
    if ((rc = axis_hs2_consume(&I, &iR, m2, sizeof m2, m3, ki))) return rc;
    if (which == 3) m3[pos] ^= 1, remac(m3, AXIS_HS3_MAC1);
    axis_hs3 r;
    if ((rc = axis_hs3_open(&R, &B, m3, sizeof m3, &r))) return rc;
    if (memcmp(r.peer_pub, I.pub, 32)) return AXIS_HS_EAUTH;
    if ((rc = axis_hs3_finish(&R, &rI, &r, kr))) return rc;
    return memcmp(ki->tx, kr->rx, 32) || memcmp(ki->rx, kr->tx, 32) ? AXIS_HS_EAUTH : 0;
}

static void test_handshake(void) {
    CHECK(AXIS_HS1_LEN <= 1232 && AXIS_HS2_LEN <= 1232 && AXIS_HS3_LEN <= 1232 && AXIS_HS2_LEN <= AXIS_HS1_LEN);
    uint8_t psk[32];
    axis_randombytes(psk, 32);
    axis_session_keys ki, kr;
    for (int with_psk = 0; with_psk < 2; with_psk++) {
        pair(with_psk ? psk : NULL, with_psk ? psk : NULL);
        CHECK(run3(0, 0, &ki, &kr) == 0);
        CHECK(ki.local_index == 0x11111111 && ki.remote_index == 0x22222222 && kr.local_index == 0x22222222 && kr.remote_index == 0x11111111);
        CHECK(memcmp(ki.tx, ki.rx, 32));
        axis_keypair a, b; // the keys drive the data plane
        axis_keypair_init(&a, ki.tx, ki.rx, ki.local_index, ki.remote_index, 0);
        axis_keypair_init(&b, kr.tx, kr.rx, kr.local_index, kr.remote_index, 0);
        uint8_t pkt[128] = {0}, st;
        memcpy(pkt + AXIS_HDR_LEN, "hello", 5);
        axis_buf bf = {pkt, 5, sizeof pkt};
        CHECK(axis_seal_batch(&a, &bf, 1) == 1 && axis_open_batch(&b, &bf, 1, &st) == 1 && !memcmp(pkt + AXIS_HDR_LEN, "hello", 5));
        axis_keypair_wipe(&a), axis_keypair_wipe(&b);
    }
    // PSK mismatch fails at the responder's auth check
    uint8_t psk2[32];
    axis_randombytes(psk2, 32);
    pair(psk, psk2);
    CHECK(run3(0, 0, &ki, &kr) == AXIS_HS_EAUTH);
    // a hello for someone else fails mac1 before any work
    pair(NULL, NULL);
    static axis_identity X;
    axis_identity_generate(&X);
    uint8_t m1[AXIS_HS1_LEN], m2[AXIS_HS2_LEN];
    axis_hs1_create(&iR, 1, m1);
    CHECK(axis_hs2_create(&X, &B, 2, m1, sizeof m1, m2) == AXIS_HS_EMAC1);
    // every region of every message is bound: one flipped bit (mac1 recomputed) fails the run
    static const size_t p1[] = {4, 8, 600, 1191};
    static const size_t p2[] = {4, 8, 12, 44, 700, 1131, 1132, 1140, 1187};
    static const size_t p3[] = {4, 8, 12, 20, 67, 68, 99, 100, 147, 148, 163};
    for (size_t i = 0; i < sizeof p1 / sizeof *p1; i++) { pair(NULL, NULL); CHECK(run3(1, p1[i], &ki, &kr) != 0); }
    for (size_t i = 0; i < sizeof p2 / sizeof *p2; i++) { pair(NULL, NULL); CHECK(run3(2, p2[i], &ki, &kr) != 0); }
    for (size_t i = 0; i < sizeof p3 / sizeof *p3; i++) { pair(NULL, NULL); CHECK(run3(3, p3[i], &ki, &kr) != 0); }
    // biscuits survive one key rotation, not two
    pair(NULL, NULL);
    uint8_t m3[AXIS_HS3_LEN];
    axis_hs3 r;
    axis_hs1_create(&iR, 1, m1), axis_hs2_create(&R, &B, 2, m1, sizeof m1, m2), axis_hs2_consume(&I, &iR, m2, sizeof m2, m3, &ki);
    axis_biscuits_rotate(&B, 1 + AXIS_BISCUIT_KEY_LIFE_NS);
    CHECK(axis_hs3_open(&R, &B, m3, sizeof m3, &r) == 0);
    axis_biscuits_rotate(&B, 1 + 2 * AXIS_BISCUIT_KEY_LIFE_NS);
    CHECK(axis_hs3_open(&R, &B, m3, sizeof m3, &r) == AXIS_HS_EAUTH);
}

static void bench(void) {
    pair(NULL, NULL);
    double ti = 0, tr = 0;
    int N = 50;
    for (int i = 0; i < N; i++) {
        uint8_t m1[AXIS_HS1_LEN], m2[AXIS_HS2_LEN], m3[AXIS_HS3_LEN];
        axis_session_keys ki, kr;
        axis_hs3 r;
        double t0 = now_ms();
        axis_hs1_create(&iR, 1, m1);
        double t1 = now_ms();
        axis_hs2_create(&R, &B, 2, m1, sizeof m1, m2);
        double t2 = now_ms();
        axis_hs2_consume(&I, &iR, m2, sizeof m2, m3, &ki);
        double t3 = now_ms();
        int ok = axis_hs3_open(&R, &B, m3, sizeof m3, &r) == 0 && axis_hs3_finish(&R, &rI, &r, &kr) == 0;
        double t4 = now_ms();
        CHECK(ok);
        ti += (t1 - t0) + (t3 - t2), tr += (t2 - t1) + (t4 - t3);
    }
    {
        uint8_t a[32], b[32], o[32], pk[AXIS_MLKEM_PK_LEN], sk[AXIS_MLKEM_SK_LEN], ct[AXIS_MLKEM_CT_LEN], ss[32];
        axis_randombytes(a, 32), axis_x25519_base(b, a);
        double t0 = now_ms();
        for (int i = 0; i < N; i++) axis_x25519(o, a, b);
        double t1 = now_ms();
        axis_mlkem_keypair(pk, sk);
        for (int i = 0; i < N; i++) axis_mlkem_encaps(ct, ss, pk);
        double t2 = now_ms();
        printf("  primitives: x25519 %.3f ms, ML-KEM-768 encaps %.3f ms\n", (t1 - t0) / N, (t2 - t1) / N);
    }
    printf("  handshake (3 msgs, %d/%d/%d B): initiator %.3f ms, responder %.3f ms (%.0f handshakes/s/core)\n", AXIS_HS1_LEN, AXIS_HS2_LEN,
           AXIS_HS3_LEN, ti / N, tr / N, 1000.0 / (tr / N));
}

int main(void) {
    test_rfc7748();
#ifdef AXIS_TEST_OPENSSL
    test_openssl();
    printf("  x25519%s / SHA3 / HMAC: match OpenSSL %s\n", OPENSSL_VERSION_NUMBER >= 0x30500000L ? " / ML-KEM-768" : "",
           OpenSSL_version(OPENSSL_VERSION));
#endif
    test_handshake();
    bench();
    if (fails) { printf("handshake: %d FAILED\n", fails); return 1; }
    printf("handshake: all passed\n");
    return 0;
}
