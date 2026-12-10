# AXIS core (experimental, D001). Targets:
#   make / make test  native: macOS (AArch64), Linux AArch64 or Linux x86_64 (AEAD via OpenSSL
#                     EVP there; needs libssl-dev). test_hs checks ML-KEM against OpenSSL >= 3.5 only
#   make op           op (BPI-R4, aarch64-linux-musl via zig, static)
#   make linux-x86    x86_64 Linux tunnel binary into build/x86 (kept for the lab scripts)
CFLAGS ?= -O2 -Wall -Wextra -Wno-unused-parameter
INC := -Iinclude -Isrc -Iarch/aarch64
SRC := src/allowedips.c src/aead_aarch64.c src/aead_evp.c src/dataplane.c src/offload.c src/x25519.c src/pq.c src/handshake.c src/device.c
ASM_PQ := src/pq_asm.S
ASM_MAC := $(wildcard arch/aarch64/*-ios64.S)
ASM_LINUX := $(wildcard arch/aarch64/*-linux64.S)
OUT ?= build

# native build (make / make test): pick assembly and OpenSSL by platform
UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)
ifeq ($(UNAME_S),Darwin)
OPENSSL ?= /opt/homebrew/opt/openssl@3
ASM_NATIVE := $(ASM_MAC)
SSL_INC := -I$(OPENSSL)/include
SSL_LIB := $(OPENSSL)/lib/libcrypto.a
LIBS :=
else
ASM_NATIVE := $(if $(filter aarch64 arm64,$(UNAME_M)),$(ASM_LINUX),)
SSL_INC :=
SSL_LIB := -lcrypto
LIBS := $(if $(filter aarch64 arm64,$(UNAME_M)),,-lcrypto) # x86: the AEAD itself is OpenSSL EVP
endif
NATIVE := $(SRC) $(ASM_PQ) $(ASM_NATIVE)

all: $(OUT)/test_core $(OUT)/test_offload $(OUT)/test_hs $(OUT)/test_device $(OUT)/test_vectors $(OUT)/axis-tun

$(OUT)/test_vectors: $(NATIVE) tests/test_vectors.c
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -DAXIS_TEST_RNG $(INC) -pthread -o $@ $(NATIVE) tests/test_vectors.c $(LIBS)
$(OUT)/test_device: $(NATIVE) tests/test_device.c include/axis/device.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) $(INC) -pthread -o $@ $(NATIVE) tests/test_device.c $(LIBS)
$(OUT)/test_hs: $(NATIVE) tests/test_hs.c include/axis/handshake.h include/axis/crypto.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) $(INC) $(SSL_INC) -DAXIS_TEST_OPENSSL -pthread -o $@ $(NATIVE) tests/test_hs.c $(SSL_LIB)
$(OUT)/test_offload: src/offload.c tests/test_offload.c include/axis/offload.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -Iinclude -o $@ src/offload.c tests/test_offload.c
$(OUT)/axis-tun: $(NATIVE) tools/axis-tun.c tools/pipe.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) $(INC) -pthread -o $@ $(NATIVE) tools/axis-tun.c $(LIBS)
$(OUT)/test_core: $(NATIVE) tests/test_core.c tests/kat.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) $(INC) $(SSL_INC) -DAXIS_TEST_OPENSSL -pthread -o $@ $(NATIVE) tests/test_core.c $(SSL_LIB)

op: $(OUT)/op/test_core $(OUT)/op/test_hs $(OUT)/op/axis-tun
$(OUT)/op/test_hs: $(SRC) $(ASM_PQ) $(ASM_LINUX) tests/test_hs.c
	mkdir -p $(OUT)/op
	zig cc -target aarch64-linux-musl -mcpu=cortex_a53 -static $(CFLAGS) $(INC) -o $@ $(SRC) $(ASM_PQ) $(ASM_LINUX) tests/test_hs.c
$(OUT)/op/axis-tun: $(SRC) $(ASM_PQ) $(ASM_LINUX) tools/axis-tun.c tools/pipe.h
	mkdir -p $(OUT)/op
	zig cc -target aarch64-linux-musl -mcpu=cortex_a53 -static $(CFLAGS) $(INC) -pthread -o $@ $(SRC) $(ASM_PQ) $(ASM_LINUX) tools/axis-tun.c
$(OUT)/op/test_core: $(SRC) $(ASM_PQ) $(ASM_LINUX) tests/test_core.c tests/kat.h
	mkdir -p $(OUT)/op
	zig cc -target aarch64-linux-musl -mcpu=cortex_a53 -static $(CFLAGS) $(INC) -pthread -o $@ $(SRC) $(ASM_PQ) $(ASM_LINUX) tests/test_core.c

linux-x86: $(OUT)/x86/test_core $(OUT)/x86/axis-tun
$(OUT)/x86/axis-tun: $(SRC) tools/axis-tun.c tools/pipe.h
	mkdir -p $(OUT)/x86
	$(CC) $(CFLAGS) $(INC) -pthread -o $@ $(SRC) $(ASM_PQ) tools/axis-tun.c -lcrypto
$(OUT)/x86/test_core: $(SRC) tests/test_core.c tests/kat.h
	mkdir -p $(OUT)/x86
	$(CC) $(CFLAGS) $(INC) -DAXIS_TEST_OPENSSL -pthread -o $@ $(SRC) $(ASM_PQ) tests/test_core.c -lcrypto

test: $(OUT)/test_core $(OUT)/test_offload $(OUT)/test_hs $(OUT)/test_device $(OUT)/test_vectors
	$(OUT)/test_core
	$(OUT)/test_offload
	$(OUT)/test_hs
	$(OUT)/test_device
	$(OUT)/test_vectors ../docs/spec/axis-v1-vectors.txt

clean:
	rm -rf $(OUT)
.PHONY: all op linux-x86 test clean
