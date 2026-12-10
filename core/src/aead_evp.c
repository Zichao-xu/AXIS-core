// Fallback AES-256-GCM through OpenSSL EVP, for platforms without an AXIS kernel yet
// (x86_64 today). Slower per packet (E007/E009); kept only so the core builds everywhere.
#if !defined(__aarch64__) || defined(AXIS_AEAD_EVP)
#include <openssl/evp.h>
#include <string.h>

#include "axis/aead.h"

typedef struct {
    EVP_CIPHER_CTX *e, *d;
} impl;
_Static_assert(sizeof(impl) <= sizeof(((axis_aead *)0)->opaque), "axis_aead too small");
#define IMPL(a) ((impl *)(void *)(a)->opaque)

const char *axis_aead_impl(void) { return "openssl-evp (fallback)"; }

int axis_aead_init(axis_aead *a, const uint8_t key[AXIS_KEY_LEN]) {
    memset(a, 0, sizeof *a);
    impl *k = IMPL(a);
    k->e = EVP_CIPHER_CTX_new();
    k->d = EVP_CIPHER_CTX_new();
    if (!k->e || !k->d) return -1;
    if (!EVP_EncryptInit_ex(k->e, EVP_aes_256_gcm(), NULL, key, NULL)) return -1;
    if (!EVP_DecryptInit_ex(k->d, EVP_aes_256_gcm(), NULL, key, NULL)) return -1;
    return 0;
}

int axis_aead_copy(axis_aead *dst, const axis_aead *src) {
    memset(dst, 0, sizeof *dst);
    impl *s = IMPL((axis_aead *)src), *d = IMPL(dst);
    d->e = EVP_CIPHER_CTX_new();
    d->d = EVP_CIPHER_CTX_new();
    if (!d->e || !d->d) return -1;
    if (!EVP_CIPHER_CTX_copy(d->e, s->e) || !EVP_CIPHER_CTX_copy(d->d, s->d)) return -1;
    return 0;
}

void axis_aead_wipe(axis_aead *a) {
    impl *k = IMPL(a);
    EVP_CIPHER_CTX_free(k->e);
    EVP_CIPHER_CTX_free(k->d);
    memset(a, 0, sizeof *a);
}

static void nonce(uint8_t n[12], uint64_t c) {
    memset(n, 0, 4);
    for (int i = 0; i < 8; i++) n[4 + i] = (uint8_t)(c >> (8 * i));
}

void axis_aead_seal(axis_aead *a, uint64_t counter, const uint8_t *ad, size_t adlen, uint8_t *out,
                    const uint8_t *in, size_t len, uint8_t tag[AXIS_TAG_LEN]) {
    impl *k = IMPL(a);
    uint8_t n[12];
    int l;
    nonce(n, counter);
    EVP_EncryptInit_ex(k->e, NULL, NULL, NULL, n);
    if (adlen) EVP_EncryptUpdate(k->e, NULL, &l, ad, (int)adlen);
    EVP_EncryptUpdate(k->e, out, &l, in, (int)len);
    EVP_EncryptFinal_ex(k->e, out + l, &l);
    EVP_CIPHER_CTX_ctrl(k->e, EVP_CTRL_AEAD_GET_TAG, AXIS_TAG_LEN, tag);
}

int axis_aead_open(axis_aead *a, uint64_t counter, const uint8_t *ad, size_t adlen, uint8_t *out,
                   const uint8_t *in, size_t len, const uint8_t tag[AXIS_TAG_LEN]) {
    impl *k = IMPL(a);
    uint8_t n[12], t[16];
    int l;
    memcpy(t, tag, 16);
    nonce(n, counter);
    EVP_DecryptInit_ex(k->d, NULL, NULL, NULL, n);
    if (adlen) EVP_DecryptUpdate(k->d, NULL, &l, ad, (int)adlen);
    EVP_DecryptUpdate(k->d, out, &l, in, (int)len);
    EVP_CIPHER_CTX_ctrl(k->d, EVP_CTRL_AEAD_SET_TAG, AXIS_TAG_LEN, t);
    if (EVP_DecryptFinal_ex(k->d, out + l, &l) <= 0) {
        memset(out, 0, len);
        return -1;
    }
    return 0;
}
#endif
