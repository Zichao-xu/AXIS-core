// X25519 (RFC 7748): Montgomery ladder over fiat-crypto's formally verified field
// arithmetic for 2^255 - 19 (third_party/fiat/curve25519_64.h, 64-bit unsaturated).
// Constant time: no secret-dependent branches or indices; conditional swaps use masks.
#include <string.h>

#include "axis/crypto.h"
#include "../../third_party/fiat/curve25519_64.h"

typedef uint64_t fe[5];

static void fe_mul(fe o, const fe a, const fe b) { fiat_25519_carry_mul(o, a, b); }
static void fe_sq(fe o, const fe a) { fiat_25519_carry_square(o, a); }
static void fe_sqn(fe o, const fe a, int n) {
    fe_sq(o, a);
    while (--n) fe_sq(o, o);
}

// z^(p-2) by the ref10 addition chain
static void fe_invert(fe o, const fe z) {
    fe t0, t1, t2, t3;
    fe_sq(t0, z);           // 2
    fe_sqn(t1, t0, 2);      // 8
    fe_mul(t1, z, t1);      // 9
    fe_mul(t0, t0, t1);     // 11
    fe_sq(t2, t0);          // 22
    fe_mul(t1, t1, t2);     // 2^5 - 1
    fe_sqn(t2, t1, 5);
    fe_mul(t1, t2, t1);     // 2^10 - 1
    fe_sqn(t2, t1, 10);
    fe_mul(t2, t2, t1);     // 2^20 - 1
    fe_sqn(t3, t2, 20);
    fe_mul(t2, t3, t2);     // 2^40 - 1
    fe_sqn(t2, t2, 10);
    fe_mul(t1, t2, t1);     // 2^50 - 1
    fe_sqn(t2, t1, 50);
    fe_mul(t2, t2, t1);     // 2^100 - 1
    fe_sqn(t3, t2, 100);
    fe_mul(t2, t3, t2);     // 2^200 - 1
    fe_sqn(t2, t2, 50);
    fe_mul(t1, t2, t1);     // 2^250 - 1
    fe_sqn(t1, t1, 5);      // 2^255 - 32
    fe_mul(o, t1, t0);      // 2^255 - 21
}

static void fe_cswap(fe a, fe b, uint64_t bit) {
    uint64_t m = fiat_25519_value_barrier_u64(0 - bit);
    for (int i = 0; i < 5; i++) {
        uint64_t x = m & (a[i] ^ b[i]);
        a[i] ^= x, b[i] ^= x;
    }
}

int axis_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    uint8_t k[32], u[32];
    memcpy(k, scalar, 32);
    k[0] &= 248, k[31] &= 127, k[31] |= 64;
    memcpy(u, point, 32);
    u[31] &= 127; // RFC 7748: ignore the top bit of u

    fe x1, x2 = {1}, z2 = {0}, x3, z3 = {1}, A, B, C, D, AA, BB, E, DA, CB, t;
    fiat_25519_from_bytes(x1, u);
    memcpy(x3, x1, sizeof x3);
    uint64_t swap = 0;
    for (int i = 254; i >= 0; i--) {
        uint64_t bit = (k[i >> 3] >> (i & 7)) & 1;
        swap ^= bit;
        fe_cswap(x2, x3, swap);
        fe_cswap(z2, z3, swap);
        swap = bit;
        fiat_25519_add(A, x2, z2);
        fiat_25519_sub(B, x2, z2);
        fiat_25519_add(C, x3, z3);
        fiat_25519_sub(D, x3, z3);
        fe_sq(AA, A);
        fe_sq(BB, B);
        fiat_25519_sub(E, AA, BB);
        fe_mul(DA, D, A);
        fe_mul(CB, C, B);
        fiat_25519_add(t, DA, CB);
        fe_sq(x3, t);
        fiat_25519_sub(t, DA, CB);
        fe_sq(t, t);
        fe_mul(z3, x1, t);
        fe_mul(x2, AA, BB);
        fiat_25519_carry_scmul_121666(t, E); // z2 = E * (BB + 121666 * E) = E * (AA + 121665 * E)
        fiat_25519_add(t, BB, t);
        fe_mul(z2, E, t);
    }
    fe_cswap(x2, x3, swap);
    fe_cswap(z2, z3, swap);
    fe_invert(z2, z2);
    fe_mul(x2, x2, z2);
    fiat_25519_to_bytes(out, x2);

    uint8_t acc = 0; // all-zero output = low-order input point: reject (contributory behaviour)
    for (int i = 0; i < 32; i++) acc |= out[i];
    axis_wipe(k, sizeof k);
    axis_wipe(&x2, sizeof x2), axis_wipe(&z2, sizeof z2), axis_wipe(&x3, sizeof x3), axis_wipe(&z3, sizeof z3);
    return acc ? 0 : -1;
}

int axis_x25519_base(uint8_t pub[32], const uint8_t priv[32]) {
    static const uint8_t nine[32] = {9};
    return axis_x25519(pub, priv, nine);
}
