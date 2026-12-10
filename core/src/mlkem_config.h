// mlkem-native build configuration for AXIS (D003): ML-KEM-768 only, AXIS randomness,
// native AArch64 / x86-64 backends where the compiler targets them.
#ifndef AXIS_MLKEM_CONFIG_H
#define AXIS_MLKEM_CONFIG_H
#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX axis_mlk
#if defined(__aarch64__) || (defined(__x86_64__) && defined(__AVX2__))
#define MLK_CONFIG_USE_NATIVE_BACKEND_ARITH
#define MLK_CONFIG_ARITH_BACKEND_FILE "native/meta.h"
#define MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202
#define MLK_CONFIG_FIPS202_BACKEND_FILE "fips202/native/auto.h"
#endif
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS // keep mlk_sha3_256 visible to pq.c
#define MLK_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
int axis_randombytes(uint8_t *out, size_t len);
static inline int mlk_randombytes(uint8_t *ptr, size_t len) { return axis_randombytes(ptr, len); }
#endif
#endif
