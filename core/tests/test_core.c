// AXIS core tests. Build with -DAXIS_TEST_OPENSSL to also cross-check the AEAD against
// OpenSSL EVP over many lengths (and to regenerate the known-answer vectors).
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "axis/aead.h"
#include "axis/dataplane.h"
#include "axis/allowedips.h"

#ifdef AXIS_TEST_OPENSSL
#include <openssl/evp.h>
#endif

static int fails;
#define CHECK(c)                                                              \
    do {                                                                      \
        if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } \
    } while (0)

static void fill(uint8_t *p, size_t n, uint32_t seed) {
    for (size_t i = 0; i < n; i++) seed = seed * 1103515245u + 12345u, p[i] = (uint8_t)(seed >> 16);
}

// FNV-1a over the output, to keep known answers short
static uint64_t fnv(const uint8_t *p, size_t n, uint64_t h) {
    for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 0x100000001b3ULL;
    return h;
}

// known answers: for len in KAT_LENS, key=fill(32,1), ad=fill(16,2), pt=fill(len,3), counter=0x0102030405060708
static const size_t KAT_LENS[] = {0, 1, 15, 16, 17, 63, 64, 65, 255, 1420, 4099};
#include "kat.h" // static const uint64_t KAT_HASH[]: fnv(ct||tag) per length

static void test_aead(void) {
    uint8_t key[32], ad[16];
    fill(key, 32, 1);
    fill(ad, 16, 2);
    axis_aead a;
    CHECK(axis_aead_init(&a, key) == 0);
    static uint8_t pt[9000], ct[9000], back[9000];
    uint8_t tag[16];

    // known answers (portable: no OpenSSL needed)
    for (size_t i = 0; i < sizeof KAT_LENS / sizeof *KAT_LENS; i++) {
        size_t n = KAT_LENS[i];
        fill(pt, n, 3);
        axis_aead_seal(&a, 0x0102030405060708ULL, ad, 16, ct, pt, n, tag);
        uint64_t h = fnv(tag, 16, fnv(ct, n, 0xcbf29ce484222325ULL));
#ifdef AXIS_KAT_PRINT
        printf("    0x%016llxULL, // len %zu\n", (unsigned long long)h, n);
#else
        if (h != KAT_HASH[i]) fprintf(stderr, "KAT mismatch at len %zu\n", n);
        CHECK(h == KAT_HASH[i]);
#endif
    }

    // round trip, in place, tamper, every length 0..2100 and several AD lengths
    for (size_t n = 0; n <= 2100; n += (n < 300 ? 1 : 29)) {
        for (size_t al = 0; al <= 40; al += 13) {
            uint8_t adv[40];
            fill(adv, al, (uint32_t)(n + al));
            fill(pt, n, (uint32_t)n);
            memcpy(ct, pt, n);
            axis_aead_seal(&a, n * 7 + al, adv, al, ct, ct, n, tag); // in place
            CHECK(axis_aead_open(&a, n * 7 + al, adv, al, back, ct, n, tag) == 0);
            CHECK(memcmp(back, pt, n) == 0);
            if (n) {
                ct[n / 2] ^= 0x40;
                CHECK(axis_aead_open(&a, n * 7 + al, adv, al, back, ct, n, tag) == -1);
                ct[n / 2] ^= 0x40;
            }
            tag[3] ^= 1;
            CHECK(axis_aead_open(&a, n * 7 + al, adv, al, back, ct, n, tag) == -1);
            tag[3] ^= 1;
            CHECK(axis_aead_open(&a, n * 7 + al + 1, adv, al, back, ct, n, tag) == -1); // wrong nonce
        }
    }

    // copy gives an independent, equivalent object
    axis_aead b;
    CHECK(axis_aead_copy(&b, &a) == 0);
    fill(pt, 100, 9);
    uint8_t t1[16], t2[16], c1[100], c2[100];
    axis_aead_seal(&a, 5, ad, 16, c1, pt, 100, t1);
    axis_aead_seal(&b, 5, ad, 16, c2, pt, 100, t2);
    CHECK(memcmp(c1, c2, 100) == 0 && memcmp(t1, t2, 16) == 0);
    axis_aead_wipe(&b);

#ifdef AXIS_TEST_OPENSSL
    EVP_CIPHER_CTX *e = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(e, EVP_aes_256_gcm(), NULL, key, NULL);
    for (size_t n = 0; n <= 9000; n += (n < 600 ? 1 : 97)) {
        uint64_t ctr = 0x1122334455667788ULL ^ n;
        uint8_t nonce[12] = {0}, et[16], eref[9000];
        for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(ctr >> (8 * i));
        fill(pt, n, (uint32_t)(n + 77));
        int l;
        EVP_EncryptInit_ex(e, NULL, NULL, NULL, nonce);
        EVP_EncryptUpdate(e, NULL, &l, ad, 16);
        EVP_EncryptUpdate(e, eref, &l, pt, (int)n);
        EVP_EncryptFinal_ex(e, eref + l, &l);
        EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_AEAD_GET_TAG, 16, et);
        axis_aead_seal(&a, ctr, ad, 16, ct, pt, n, tag);
        CHECK(memcmp(ct, eref, n) == 0 && memcmp(tag, et, 16) == 0);
    }
    EVP_CIPHER_CTX_free(e);
    printf("  aead: matches OpenSSL EVP for 0..9000 bytes\n");
#endif
    axis_aead_wipe(&a);
}

static void test_dataplane(void) {
    uint8_t k1[32], k2[32];
    fill(k1, 32, 11);
    fill(k2, 32, 12);
    axis_keypair a, b; // a sends with k1, b receives with k1 (and vice versa)
    CHECK(axis_keypair_init(&a, k1, k2, 100, 200, 0) == 0);
    CHECK(axis_keypair_init(&b, k2, k1, 200, 100, 0) == 0);

    enum { N = 16 };
    static uint8_t mem[N][2048], orig[N][1500];
    axis_buf bufs[N];
    uint8_t st[N];
    for (int i = 0; i < N; i++) {
        uint32_t len = (uint32_t)(i * 97 % 1400);
        fill(orig[i], len, (uint32_t)i);
        memcpy(mem[i] + AXIS_HDR_LEN, orig[i], len);
        bufs[i] = (axis_buf){mem[i], len, sizeof mem[i]};
    }
    CHECK(axis_seal_batch(&a, bufs, N) == N);
    static uint8_t wire[N][2048];
    uint32_t wlen[N];
    for (int i = 0; i < N; i++) memcpy(wire[i], mem[i], bufs[i].len), wlen[i] = bufs[i].len;

    // reverse order delivery is fine (within the window)
    axis_buf rb[N];
    for (int i = 0; i < N; i++) rb[i] = (axis_buf){mem[N - 1 - i], wlen[N - 1 - i], 2048};
    CHECK(axis_open_batch(&b, rb, N, st) == N);
    for (int i = 0; i < N; i++) {
        CHECK(st[i] == AXIS_OK);
        CHECK(rb[i].len == wlen[N - 1 - i] - AXIS_OVERHEAD);
        CHECK(memcmp(rb[i].data + AXIS_HDR_LEN, orig[N - 1 - i], rb[i].len) == 0);
    }

    // replay of an already accepted packet
    uint8_t p[2048];
    memcpy(p, wire[3], wlen[3]);
    axis_buf one = {p, wlen[3], 2048};
    CHECK(axis_open_batch(&b, &one, 1, st) == 0 && st[0] == AXIS_EREPLAY);

    // tampered header (AAD), tampered body, wrong index, truncated
    CHECK(axis_seal_batch(&a, (axis_buf[]){{p, 0, 2048}}, 1) == 1); // fresh packet, counter 16
    uint8_t q[64];
    memcpy(q, p, 32);
    q[2] = 1; // reserved bytes must be zero
    one = (axis_buf){q, 32, 64};
    CHECK(axis_open_batch(&b, &one, 1, st) == 0 && st[0] == AXIS_EFORMAT);
    memcpy(q, p, 32);
    q[8] ^= 1; // counter is authenticated (also changes the nonce)
    one = (axis_buf){q, 32, 64};
    CHECK(axis_open_batch(&b, &one, 1, st) == 0 && st[0] == AXIS_EAUTH);
    memcpy(q, p, 32);
    q[4] ^= 1;
    one = (axis_buf){q, 32, 64};
    CHECK(axis_open_batch(&b, &one, 1, st) == 0 && st[0] == AXIS_EINDEX);
    one = (axis_buf){p, 20, 2048};
    CHECK(axis_open_batch(&b, &one, 1, st) == 0 && st[0] == AXIS_EFORMAT);
    // a failed authentication must not consume the counter: the genuine packet still opens
    one = (axis_buf){p, 32, 2048};
    CHECK(axis_open_batch(&b, &one, 1, st) == 1 && st[0] == AXIS_OK);

    // duplicate inside one batch: second copy rejected
    memcpy(mem[0] + AXIS_HDR_LEN, "hello", 5);
    bufs[0] = (axis_buf){mem[0], 5, 2048};
    axis_seal_batch(&a, bufs, 1);
    memcpy(mem[1], mem[0], bufs[0].len);
    axis_buf dup[2] = {{mem[0], bufs[0].len, 2048}, {mem[1], bufs[0].len, 2048}};
    CHECK(axis_open_batch(&b, dup, 2, st) == 1 && st[0] == AXIS_OK && st[1] == AXIS_EREPLAY);

    // counter exhaustion
    axis_keypair c;
    CHECK(axis_keypair_init(&c, k1, k2, 1, 2, AXIS_REJECT_AFTER_MESSAGES - 1) == 0);
    axis_buf two[2] = {{mem[2], 0, 2048}, {mem[3], 0, 2048}};
    CHECK(axis_seal_batch(&c, two, 2) == 1);
    CHECK(axis_seal_batch(&c, two, 1) == 0);
    CHECK(axis_seal_batch_on(&c, &c.tx, 1, two, 1) == 1); // exhaustion is per lane (D006)
    CHECK(axis_seal_batch_on(&c, &c.tx, AXIS_LANES, two, 1) == 0);
    axis_keypair_wipe(&c);

    // lanes (D006): the same sequence on two lanes is two distinct packets; each lane has its
    // own window; an out-of-range lane is malformed; the lane is authenticated
    axis_keypair la, lb;
    CHECK(axis_keypair_init(&la, k1, k2, 1, 2, 0) == 0 && axis_keypair_init(&lb, k2, k1, 2, 1, 0) == 0);
    axis_buf l0 = {mem[4], 3, 2048}, l5 = {mem[5], 3, 2048};
    memcpy(mem[4] + AXIS_HDR_LEN, "abc", 3), memcpy(mem[5] + AXIS_HDR_LEN, "abc", 3);
    CHECK(axis_seal_batch_on(&la, &la.tx, 0, &l0, 1) == 1 && axis_seal_batch_on(&la, &la.tx, 5, &l5, 1) == 1);
    CHECK(memcmp(mem[4] + 8, mem[5] + 8, 7) == 0 && mem[5][15] == 5 && memcmp(mem[4] + 16, mem[5] + 16, 3) != 0);
    uint8_t keep[64];
    memcpy(keep, mem[5], l5.len);
    axis_buf both[2] = {{mem[4], l0.len, 2048}, {mem[5], l5.len, 2048}};
    CHECK(axis_open_batch(&lb, both, 2, st) == 2);
    one = (axis_buf){keep, 3 + AXIS_OVERHEAD, 64};
    CHECK(axis_open_batch(&lb, &one, 1, st) == 0 && st[0] == AXIS_EREPLAY); // replay on lane 5
    memcpy(q, keep, 3 + AXIS_OVERHEAD);
    q[15] = 6; // move to another lane: authentication fails (the lane is in the nonce and the AD)
    one = (axis_buf){q, 3 + AXIS_OVERHEAD, 64};
    CHECK(axis_open_batch(&lb, &one, 1, st) == 0 && st[0] == AXIS_EAUTH);
    q[15] = AXIS_LANES;
    one = (axis_buf){q, 3 + AXIS_OVERHEAD, 64};
    CHECK(axis_open_batch(&lb, &one, 1, st) == 0 && st[0] == AXIS_EFORMAT);
    // one lane far ahead does not age out another lane (the E012 failure with a shared counter)
    for (int k = 0; k < 3 * AXIS_REPLAY_BITS / 16; k++) {
        static uint8_t fm[16][128];
        axis_buf f[16];
        for (int j = 0; j < 16; j++) f[j] = (axis_buf){fm[j], 1, 128};
        axis_seal_batch_on(&la, &la.tx, 2, f, 16);
        CHECK(axis_open_batch(&lb, f, 16, (uint8_t[16]){0}) == 16);
    }
    axis_buf late = {mem[6], 3, 2048};
    memcpy(mem[6] + AXIS_HDR_LEN, "xyz", 3);
    CHECK(axis_seal_batch_on(&la, &la.tx, 0, &late, 1) == 1 && axis_open_batch(&lb, &late, 1, st) == 1);
    axis_keypair_wipe(&la);
    axis_keypair_wipe(&lb);
    axis_keypair_wipe(&a);
    axis_keypair_wipe(&b);
}

// Multi-core: 4 workers seal concurrently (counters must stay unique), then 4 workers open
// with every packet handed to two of them: each packet is accepted exactly once.
enum { PW = 4, PN = 2048 };
static axis_keypair pa_, pb_;
static uint8_t pmem[2][PN][128];
static axis_buf pbufs[2][PN];
static size_t pok[PW];
static void *seal_worker(void *arg) {
    size_t w = (size_t)arg;
    axis_aead tx;
    axis_aead_copy(&tx, &pa_.tx);
    for (size_t i = w * 16; i < PN; i += PW * 16) {
        for (size_t j = i; j < i + 16; j++) pbufs[0][j] = (axis_buf){pmem[0][j], 8, 128};
        axis_seal_batch_on(&pa_, &tx, (unsigned)(w % 3), &pbufs[0][i], 16); // lanes shared by some workers, not by others
    }
    axis_aead_wipe(&tx);
    return NULL;
}
static void *open_worker(void *arg) {
    size_t w = (size_t)arg, ok = 0;
    axis_aead rx;
    axis_aead_copy(&rx, &pb_.rx);
    uint8_t st[32];
    // worker w takes blocks w and w+1 (mod PW) of each 32-packet stripe: every packet twice
    for (size_t base = 0; base < PN; base += 32 * PW) {
        for (size_t r = 0; r < 2; r++) {
            size_t blk = (w + r) % PW, off = base + blk * 32;
            axis_buf *b = &pbufs[r][off];
            for (size_t j = 0; j < 32; j++) b[j] = (axis_buf){pmem[r][off + j], 8 + AXIS_OVERHEAD, 128};
            ok += axis_open_batch_on(&pb_, &rx, b, 32, st);
        }
    }
    pok[w] = ok;
    axis_aead_wipe(&rx);
    return NULL;
}
static void test_parallel(const uint8_t *k1, const uint8_t *k2) {
    CHECK(axis_keypair_init(&pa_, k1, k2, 1, 2, 0) == 0 && axis_keypair_init(&pb_, k2, k1, 2, 1, 0) == 0);
    pthread_t t[PW];
    for (size_t w = 0; w < PW; w++) pthread_create(&t[w], NULL, seal_worker, (void *)w);
    for (size_t w = 0; w < PW; w++) pthread_join(t[w], NULL);
    static uint8_t seen[3][PN]; // (lane, sequence) unique across workers
    for (size_t i = 0; i < PN; i++) {
        uint64_t c = 0;
        for (int b = 7; b >= 0; b--) c = c << 8 | pmem[0][i][8 + b];
        uint64_t l = c >> AXIS_LANE_SHIFT, q = c & AXIS_SEQ_MASK;
        CHECK(l < 3 && q < PN && !seen[l][q]);
        if (l < 3 && q < PN) seen[l][q] = 1;
    }
    memcpy(pmem[1], pmem[0], sizeof pmem[0]);
    for (size_t w = 0; w < PW; w++) pthread_create(&t[w], NULL, open_worker, (void *)w);
    size_t ok = 0;
    for (size_t w = 0; w < PW; w++) pthread_join(t[w], NULL), ok += pok[w];
    CHECK(ok == PN);
    axis_keypair_wipe(&pa_);
    axis_keypair_wipe(&pb_);
}

static void test_replay(void) {
    axis_replay r;
    memset(&r, 0, sizeof r);
    CHECK(axis_replay_commit(&r, 0));
    CHECK(!axis_replay_commit(&r, 0));
    CHECK(axis_replay_commit(&r, 5));
    CHECK(axis_replay_commit(&r, 3));
    CHECK(!axis_replay_commit(&r, 3));
    CHECK(axis_replay_commit(&r, 100000));
    CHECK(!axis_replay_commit(&r, 5));                                     // now far too old
    CHECK(axis_replay_commit(&r, 100000 - (AXIS_REPLAY_BITS - 64) + 1));   // oldest still allowed
    CHECK(!axis_replay_commit(&r, 100000 - (AXIS_REPLAY_BITS - 64)));      // just outside
    for (uint64_t c = 100001; c < 100001 + 3 * AXIS_REPLAY_BITS; c++) CHECK(axis_replay_commit(&r, c));
    for (uint64_t c = 100001 + 3 * AXIS_REPLAY_BITS - 100; c < 100001 + 3 * AXIS_REPLAY_BITS; c++) CHECK(!axis_replay_commit(&r, c));
    CHECK(!axis_replay_commit(&r, AXIS_REJECT_AFTER_MESSAGES));
}

// allowed IPs (spec 8.6): longest prefix wins, families kept apart, source vs destination
static void test_aip(void) {
    axis_aip t = {0};
    int A, B, C;
    CHECK(axis_aip_add(&t, "10.0.0.0/8", &A) == 0 && axis_aip_add(&t, "10.1.0.0/16", &B) == 0);
    CHECK(axis_aip_add(&t, "10.1.2.3", &C) == 0 && axis_aip_add(&t, "fd00::/64", &B) == 0);
    CHECK(axis_aip_add(&t, "10.0.0.0/33", &A) == -1 && axis_aip_add(&t, "nonsense", &A) == -1 && axis_aip_add(&t, "10.0.0.0/", &A) == -1);
    uint8_t v4[20] = {0x45}, v6[40] = {0x60};
    uint8_t s4[4] = {10, 1, 9, 9}, d4[4] = {10, 2, 0, 1};
    memcpy(v4 + 12, s4, 4), memcpy(v4 + 16, d4, 4);
    CHECK(axis_aip_lookup(&t, v4, 20, 1) == &B && axis_aip_lookup(&t, v4, 20, 0) == &A);
    v4[15] = 3, v4[14] = 2; // source 10.1.2.3: the /32 beats the /16
    CHECK(axis_aip_lookup(&t, v4, 20, 1) == &C);
    v4[12] = 192; // 192.1.2.3: nobody
    CHECK(axis_aip_lookup(&t, v4, 20, 1) == NULL);
    v6[8] = 0xfd, v6[24] = 0xfe; // source fd00::, destination fe00::
    CHECK(axis_aip_lookup(&t, v6, 40, 1) == &B && axis_aip_lookup(&t, v6, 40, 0) == NULL);
    CHECK(axis_aip_lookup(&t, v4, 10, 1) == NULL); // truncated
    CHECK(axis_aip_add(&t, "0.0.0.0/0", &C) == 0 && axis_aip_lookup(&t, v4, 20, 1) == &C); // default route
    CHECK(axis_aip_add(&t, "10.1.0.0/16", &A) == 0); // same prefix again: reassigned
    v4[12] = 10, v4[13] = 1, v4[14] = 7;
    CHECK(axis_aip_lookup(&t, v4, 20, 1) == &A);
    axis_aip_free(&t);
}

int main(void) {
    printf("axis core tests (aead: %s)\n", axis_aead_impl());
    test_aead();
    test_dataplane();
    test_replay();
    test_aip();
    {
        uint8_t k1[32], k2[32];
        fill(k1, 32, 7), fill(k2, 32, 8);
        test_parallel(k1, k2);
    }
    if (fails) { printf("%d FAILED\n", fails); return 1; }
    printf("all passed\n");
    return 0;
}
