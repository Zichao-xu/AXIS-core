// AXIS handshake (D005, primitives per D003): KEM first, three messages, stateless responder.
//   msg1 I->R  hello: ephemeral ML-KEM-768 public key only                       1224 bytes
//   msg2 R->I  resp:  ephemeral X25519, ML-KEM ciphertext, biscuit (R's state)   1220 bytes
//   msg3 I->R  conf:  biscuit back, ephemeral X25519, AEAD(I's static), auth     196 bytes
// then R's first data packet (possibly empty) confirms R to I. Every message fits the IPv6
// minimum MTU (1232 bytes of UDP payload). One chaining key absorbs every message and
// secret; replay protection uses biscuit numbers, no clocks.
// I/O-free and clock-free: the caller supplies time for biscuit-key rotation, sends and
// receives the bytes, looks up peers and keeps the biscuit-number replay window.
#pragma once
#include <stdint.h>

#include "axis/crypto.h"
#include "axis/dataplane.h"

#define AXIS_HS_VERSION AXIS_PROTOCOL_VERSION
#define AXIS_MSG_HELLO 1
#define AXIS_MSG_RESP 2
#define AXIS_MSG_COOKIE 3
#define AXIS_MSG_CONF 5
#define AXIS_HS1_LEN 1224
#define AXIS_HS2_LEN 1220
#define AXIS_HS3_LEN 196
#define AXIS_COOKIE_LEN 48
#define AXIS_BISCUIT_LEN 56
#define AXIS_HS1_MAC1 1192 // mac1 / mac2 offsets (each 16 bytes; mac2 = mac1 + 16)
#define AXIS_HS2_MAC1 1188
#define AXIS_HS3_MAC1 164
#define AXIS_HS_MAX_LEN AXIS_HS1_LEN
#define AXIS_BISCUIT_KEY_LIFE_NS (120ULL * 1000000000ULL)

// Our long-term identity.
typedef struct {
    uint8_t priv[32], pub[32];
    uint8_t mac1_key[32]; // HASH("mac1----" || pub): mac1 of every handshake message of sessions we answer
    uint8_t ck0[32];      // HASH(CONSTRUCTION || pub): chain start of sessions we answer
} axis_identity;

// Responder-side biscuit state (the only responder state before authentication).
typedef struct {
    uint8_t key[2][32]; // current, previous
    uint64_t key_ns;    // when key[0] was made (0 = never)
    uint64_t next_no;   // biscuit numbers never repeat in a process: AEAD nonce + replay id
} axis_biscuits;

// One configured peer, plus the initiator's in-flight state.
typedef struct {
    uint8_t pub[32];      // peer static key
    uint8_t psk[32];      // zero if none
    uint8_t mac1_key[32]; // HASH("mac1----" || peer pub): mac1 of sessions we start to this peer
    uint8_t ck0[32];      // HASH(CONSTRUCTION || peer pub)
    uint8_t ss[32];       // DH(our static, peer static), precomputed
    // initiator state: stage 1 = hello sent, waiting for resp
    int stage;
    uint32_t sidi;
    uint8_t ck[32];
    uint8_t kem_sk[AXIS_MLKEM_SK_LEN];
} axis_peer;

// Result of a completed handshake: feed into axis_keypair_init (counters start at 0).
typedef struct {
    uint8_t tx[32], rx[32];
    uint32_t local_index, remote_index;
} axis_session_keys;

// A msg3 whose biscuit and initiator identity check out, before the peer-specific part.
typedef struct {
    uint8_t peer_pub[32]; // authenticated by the static AEAD; confirmed by the auth tag in finish
    uint32_t sidi, sidr;
    uint64_t biscuit_no;
    uint8_t ck[32], e_priv[32], ei[32];
    const uint8_t *auth;
} axis_hs3;

enum { AXIS_HS_OK = 0, AXIS_HS_EFORMAT = -1, AXIS_HS_EMAC1 = -2, AXIS_HS_EAUTH = -3, AXIS_HS_ESTATE = -4, AXIS_HS_ECRYPTO = -5,
       AXIS_HS_EREPLAY = -6, AXIS_HS_ECOOKIE = -7 };

int axis_identity_init(axis_identity *id, const uint8_t priv[32]);
int axis_identity_generate(axis_identity *id);
int axis_peer_init(axis_peer *p, const axis_identity *self, const uint8_t peer_pub[32], const uint8_t psk[32] /* NULL = none */);
void axis_peer_wipe(axis_peer *p);
void axis_peer_cancel(axis_peer *p); // drop in-flight initiator state
void axis_biscuits_rotate(axis_biscuits *b, uint64_t now_ns);

// Initiator: msg1. Keeps its state in p (stage 1).
int axis_hs1_create(axis_peer *p, uint32_t sidi, uint8_t out[AXIS_HS1_LEN]);
// Responder: msg2 for a msg1, keeping no state (it goes into the biscuit). Checks mac1.
int axis_hs2_create(const axis_identity *self, axis_biscuits *b, uint32_t sidr, const uint8_t *msg1, size_t len,
                    uint8_t out[AXIS_HS2_LEN]);
// Initiator: consumes msg2, produces msg3 and the session keys; clears the stage.
int axis_hs2_consume(const axis_identity *self, axis_peer *p, const uint8_t *msg2, size_t len, uint8_t out[AXIS_HS3_LEN],
                     axis_session_keys *keys);
// Responder: biscuit number of a msg3 (for the replay check before any public-key work).
int axis_hs3_biscuit_no(const uint8_t *msg3, size_t len, uint64_t *no);
// Responder: opens the biscuit and the initiator identity (checks mac1).
int axis_hs3_open(const axis_identity *self, const axis_biscuits *b, const uint8_t *msg3, size_t len, axis_hs3 *r);
// Responder: with the peer found by r->peer_pub, completes and checks the auth tag.
int axis_hs3_finish(const axis_identity *self, const axis_peer *p, axis_hs3 *r, axis_session_keys *keys);

// Message type of a received datagram, or -1.
int axis_msg_type(const uint8_t *msg, size_t len);
