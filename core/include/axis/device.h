// AXIS device (D004, handshake per D005): one identity, many peers, symmetric handshakes,
// stateless responder (biscuits), cookie DoS defence.
// I/O-free and clock-free. The caller owns sockets, time, the "under load" signal and the
// mapping from inner packets to peers (no routing table here).
//
// Not thread-safe: serialise calls with one lock. A keypair returned by axis_device_tx /
// axis_device_rx holds a reference: it may be used without the lock and must be released
// with axis_keypair_put (no lock needed). A referenced slot is never recycled or wiped.
#pragma once
#include "axis/dataplane.h"
#include "axis/handshake.h"

#define AXIS_REKEY_AFTER_TIME_NS (120ULL * 1000000000ULL)
#define AXIS_REJECT_AFTER_TIME_NS (180ULL * 1000000000ULL)
#define AXIS_REKEY_TIMEOUT_NS (5ULL * 1000000000ULL)
#define AXIS_REKEY_ATTEMPT_TIME_NS (90ULL * 1000000000ULL)
#define AXIS_TAKEOVER_TIME_NS (AXIS_REJECT_AFTER_TIME_NS - 15ULL * 1000000000ULL) // either side rekeys
#define AXIS_COOKIE_SECRET_LIFE_NS (120ULL * 1000000000ULL)
#define AXIS_KEEPALIVE_NS (10ULL * 1000000000ULL) // passive keepalive; dead peer after this + REKEY_TIMEOUT
#define AXIS_PEER_SLOTS 6
#define AXIS_ENDPOINT_MAX 28

typedef struct {
    uint8_t len;
    uint8_t b[AXIS_ENDPOINT_MAX];
} axis_endpoint; // opaque to the core (e.g. a sockaddr)

typedef struct axis_dpeer axis_dpeer;

typedef struct {
    axis_keypair kp;  // first member: a keypair pointer is its slot
    axis_aead ctl;    // the device's own sealing context (confirmations, keepalives): the
                      // caller's threads use kp.tx (or copies), so never share one context
    _Atomic int refs; // keypairs handed out and not yet released
    axis_dpeer *peer;
    uint64_t born_ns;
    int in_use, we_initiated;
} axis_slot;

struct axis_dpeer {
    axis_peer hs; // handshake config and the initiator's in-flight state
    axis_endpoint ep;
    int have_ep;
    axis_slot *cur, *prev, *next;
    axis_slot slots[AXIS_PEER_SLOTS];
    uint64_t attempt_start_ns, last_sent_ns; // current initiation attempt
    int conf_pending;                        // msg3 sent, the responder has not confirmed yet
    uint8_t last_msg[AXIS_HS_MAX_LEN];       // our last msg1 or msg3: resent on retry / with mac2
    size_t last_len, last_mac1;
    uint8_t sent_mac1[16];                   // mac1 of last_msg (cookie AD)
    uint8_t cookie[16];
    uint64_t cookie_ns; // 0 = none
    uint8_t cookie_key[32]; // HASH("cookie--" || peer pub): opens cookie replies from this peer
    uint64_t handshakes;
    // liveness (WireGuard semantics): last data we received / anything we sent, first data
    // sent since we last heard from the peer, optional persistent keepalive (0 = off)
    uint64_t last_rx_data_ns, last_tx_ns, unanswered_ns, keepalive_ns;
};

typedef struct {
    uint32_t idx;
    uint8_t kind; // 0 empty, 1 pending initiation (peer), 2 keypair slot, 3 tombstone
    void *ptr;
} axis_index_entry;

typedef struct {
    axis_identity id;
    axis_dpeer *peers;
    size_t npeers, maxpeers;
    axis_index_entry *index;
    size_t index_cap; // power of two
    uint8_t cookie_key[32]; // HASH("cookie--" || our pub): seals cookie replies we send
    uint8_t cookie_secret[32];
    uint64_t cookie_secret_ns;
    uint64_t cookie_nonce; // random start, +1 per cookie reply (never repeats in a process)
    axis_biscuits biscuits;
    axis_replay biscuit_seen; // replay window over biscuit numbers of accepted msg3
    uint64_t stat_cookies_sent, stat_rejected;
} axis_device;

// A message the core wants sent.
typedef struct {
    axis_dpeer *peer;
    axis_endpoint to;
    size_t len; // 0 = nothing
    uint8_t msg[AXIS_HS_MAX_LEN];
} axis_out;

int axis_device_init(axis_device *d, const uint8_t priv[32], size_t max_peers);
void axis_device_free(axis_device *d);
axis_dpeer *axis_device_add_peer(axis_device *d, const uint8_t pub[32], const uint8_t psk[32], const axis_endpoint *ep);

// A received handshake or cookie message (types 1, 2, 3, 5). May fill *out with a reply
// (msg2, msg3, a cookie, or the responder's confirmation packet). Returns the peer only when
// the message authenticated it (a completed msg3); *rc gets AXIS_HS_* (0 = ok).
axis_dpeer *axis_device_control(axis_device *d, uint64_t now_ns, int under_load, const uint8_t *msg, size_t len,
                                const axis_endpoint *from, axis_out *out, int *rc);

// Release a keypair returned by axis_device_tx / axis_device_rx.
void axis_keypair_put(axis_keypair *kp);
// Receive data: keypair (and peer) for a receiver index, NULL if unknown or expired.
axis_keypair *axis_device_rx(axis_device *d, uint32_t receiver_index, uint64_t now_ns, axis_dpeer **peer);
// After authenticating data under kp from `from` (NULL: no roaming update): endpoint update,
// key confirmation, liveness. `data`: the run held a non-empty packet (keepalives do not
// call for a keepalive back).
void axis_device_rx_ok(axis_device *d, axis_dpeer *p, axis_keypair *kp, const axis_endpoint *from, uint64_t now_ns, int data);

// Send data to p: the keypair to use (NULL: none yet; else release it after sealing). May fill
// *out with an initiation.
// A new key is used only after the responder confirmed it (its first packet under that key).
axis_keypair *axis_device_tx(axis_device *d, axis_dpeer *p, uint64_t now_ns, axis_out *out);
// Once a second, independent of traffic. Device: rotates biscuit keys and the cookie secret on
// schedule (an idle node still forgets them: forward secrecy after <= 2 x 120 s) and wipes
// keypairs past REJECT_AFTER_TIME that nobody holds. Every peer: handshake retries / give-up,
// dead-peer detection (new handshake after 15 s of unanswered data), passive and persistent
// keepalives (a persistent keepalive with no usable key starts a handshake, like data would).
// Each message to send is passed to emit (called with the device lock held).
typedef void (*axis_emit)(void *ctx, const axis_out *o);
void axis_device_tick(axis_device *d, uint64_t now_ns, axis_emit emit, void *ctx);
