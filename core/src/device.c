// AXIS device: peers, index table, symmetric handshakes, cookies. Spec: D004.
#include <stdatomic.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "axis/aead.h"
#include "axis/device.h"

enum { IX_EMPTY = 0, IX_PENDING = 1, IX_SLOT = 2, IX_TOMB = 3 };

// ---------------- index table (open addressing, linear probing) ----------------

static axis_index_entry *ix_find(axis_device *d, uint32_t idx) {
    size_t m = d->index_cap - 1;
    for (size_t i = (idx * 2654435761u) & m, n = 0; n < d->index_cap; i = (i + 1) & m, n++) {
        axis_index_entry *e = &d->index[i];
        if (e->kind == IX_EMPTY) return NULL;
        if (e->kind != IX_TOMB && e->idx == idx) return e;
    }
    return NULL;
}

static void ix_put(axis_device *d, uint32_t idx, uint8_t kind, void *ptr) {
    size_t m = d->index_cap - 1;
    for (size_t i = (idx * 2654435761u) & m;; i = (i + 1) & m) {
        axis_index_entry *e = &d->index[i];
        if (e->kind == IX_EMPTY || e->kind == IX_TOMB) { *e = (axis_index_entry){idx, kind, ptr}; return; }
    }
}

static void ix_del(axis_device *d, uint32_t idx) {
    axis_index_entry *e = ix_find(d, idx);
    if (e) e->kind = IX_TOMB, e->ptr = NULL;
}

static uint32_t ix_new(axis_device *d) {
    for (;;) {
        uint32_t x;
        axis_randombytes((uint8_t *)&x, sizeof x);
        if (x && !ix_find(d, x)) return x;
    }
}

// ---------------- helpers ----------------

static void mac16(uint8_t out[16], const uint8_t *key, size_t keylen, const uint8_t *m, size_t len) {
    uint8_t full[32];
    axis_hmac(full, key, keylen, m, len, NULL, 0);
    memcpy(out, full, 16);
}

static int alive(const axis_slot *s, uint64_t now) { return s && now - s->born_ns < AXIS_REJECT_AFTER_TIME_NS; }

static void set_ep(axis_dpeer *p, const axis_endpoint *from) {
    if (from && from->len <= AXIS_ENDPOINT_MAX) p->ep = *from, p->have_ep = 1;
}

static void rotate_cookie_secret(axis_device *d, uint64_t now) {
    if (d->cookie_secret_ns && now - d->cookie_secret_ns < AXIS_COOKIE_SECRET_LIFE_NS) return;
    axis_randombytes(d->cookie_secret, 32);
    d->cookie_secret_ns = now ? now : 1;
}

static void cookie_for(axis_device *d, uint8_t c[16], const axis_endpoint *from) {
    mac16(c, d->cookie_secret, 32, from->b, from->len);
}

// mac2 over msg[0..mac2) with the cookie we hold for p (zero when none or stale)
static void put_mac2(axis_dpeer *p, uint8_t *msg, size_t mac2_off, uint64_t now) {
    if (p->cookie_ns && now - p->cookie_ns < AXIS_COOKIE_SECRET_LIFE_NS) mac16(msg + mac2_off, p->cookie, 16, msg, mac2_off);
    else memset(msg + mac2_off, 0, 16);
}

static int mac1_ok(const axis_device *d, const uint8_t *msg, size_t mac1_off) {
    uint8_t m[16];
    mac16(m, d->id.mac1_key, 32, msg, mac1_off);
    return !axis_ct_compare(m, msg + mac1_off, 16);
}

// Under load, a handshake message must carry mac2 for its source; otherwise answer with a
// cookie and do no asymmetric work. Returns 1 if the message may proceed.
static int cookie_gate(axis_device *d, uint64_t now, int under_load, const uint8_t *msg, size_t mac1_off,
                       const axis_endpoint *from, axis_out *out) {
    if (!under_load) return 1;
    size_t mac2_off = mac1_off + 16;
    uint8_t c[16], m2[16];
    rotate_cookie_secret(d, now);
    cookie_for(d, c, from);
    mac16(m2, c, 16, msg, mac2_off);
    if (!axis_ct_compare(m2, msg + mac2_off, 16)) return 1;
    // cookie reply: type, version, 0, 0, receiver index (= their sender index), nonce, AEAD(cookie)
    uint8_t *r = out->msg;
    memset(r, 0, AXIS_COOKIE_LEN);
    r[0] = AXIS_MSG_COOKIE, r[1] = AXIS_PROTOCOL_VERSION;
    memcpy(r + 4, msg + 4, 4);
    uint64_t n = d->cookie_nonce++;
    for (int i = 0; i < 8; i++) r[8 + i] = (uint8_t)(n >> (8 * i));
    axis_aead a;
    axis_aead_init(&a, d->cookie_key);
    axis_aead_seal(&a, n, msg + mac1_off, 16, r + 16, c, 16, r + 32); // AD = their mac1
    axis_aead_wipe(&a);
    out->to = *from, out->len = AXIS_COOKIE_LEN, out->peer = NULL;
    d->stat_cookies_sent++;
    return 0;
}

static int held(axis_slot *s) { return atomic_load_explicit(&s->refs, memory_order_acquire) > 0; }

static void slot_wipe(axis_device *d, axis_slot *s) {
    if (s->in_use) ix_del(d, s->kp.local_index), axis_aead_wipe(&s->ctl);
    axis_keypair_wipe(&s->kp);
    s->in_use = 0;
}

// a free keypair slot of p: never current / previous / next or held by a caller; unused first,
// else the oldest. NULL if every candidate is held (the handshake is dropped and retried).
static axis_slot *slot_alloc(axis_device *d, axis_dpeer *p) {
    axis_slot *best = NULL;
    for (int i = 0; i < AXIS_PEER_SLOTS; i++) {
        axis_slot *s = &p->slots[i];
        if (s == p->cur || s == p->prev || s == p->next || held(s)) continue;
        if (!s->in_use) { best = s; break; }
        if (!best || s->born_ns < best->born_ns) best = s;
    }
    if (best) slot_wipe(d, best);
    return best;
}

static axis_slot *install(axis_device *d, axis_dpeer *p, const axis_session_keys *k, uint64_t now, int we_initiated) {
    axis_slot *s = slot_alloc(d, p);
    if (!s || axis_keypair_init(&s->kp, k->tx, k->rx, k->local_index, k->remote_index, 0)) return NULL;
    if (axis_aead_copy(&s->ctl, &s->kp.tx)) { axis_keypair_wipe(&s->kp); return NULL; }
    s->peer = p, s->born_ns = now, s->in_use = 1, s->we_initiated = we_initiated;
    ix_put(d, k->local_index, IX_SLOT, s);
    p->handshakes++;
    return s;
}

static void cancel_pending(axis_device *d, axis_dpeer *p) {
    if (p->hs.stage) ix_del(d, p->hs.sidi);
    axis_peer_cancel(&p->hs);
}

static void remember(axis_dpeer *p, const uint8_t *m, size_t len, size_t mac1, uint64_t now) {
    memcpy(p->last_msg, m, len);
    p->last_len = len, p->last_mac1 = mac1;
    memcpy(p->sent_mac1, m + mac1, 16);
    p->last_sent_ns = now;
}

static void resend(axis_dpeer *p, uint64_t now, axis_out *out) { // last msg1 / msg3, mac2 refreshed
    put_mac2(p, p->last_msg, p->last_mac1 + 16, now);
    memcpy(out->msg, p->last_msg, p->last_len);
    out->to = p->ep, out->len = p->last_len, out->peer = p;
    p->last_sent_ns = now;
}

static void initiate(axis_device *d, axis_dpeer *p, uint64_t now, axis_out *out) {
    if (!p->have_ep) return; // nowhere to send: wait until the peer reaches us
    if ((p->hs.stage || p->conf_pending) && now - p->last_sent_ns < AXIS_REKEY_TIMEOUT_NS) return;
    cancel_pending(d, p);
    p->conf_pending = 0;
    uint32_t idx = ix_new(d);
    uint8_t m[AXIS_HS1_LEN];
    if (axis_hs1_create(&p->hs, idx, m)) return;
    ix_put(d, idx, IX_PENDING, p);
    put_mac2(p, m, AXIS_HS1_MAC1 + 16, now);
    remember(p, m, AXIS_HS1_LEN, AXIS_HS1_MAC1, now);
    if (!p->attempt_start_ns) p->attempt_start_ns = now ? now : 1;
    memcpy(out->msg, m, AXIS_HS1_LEN);
    out->to = p->ep, out->len = AXIS_HS1_LEN, out->peer = p;
}

// the responder's confirmation: an empty data packet under the new key
static void confirm(axis_slot *s, const axis_endpoint *to, axis_out *out) {
    axis_buf b = {out->msg, 0, sizeof out->msg};
    memset(out->msg, 0, AXIS_OVERHEAD);
    out->len = axis_seal_batch_on(&s->kp, &s->ctl, 0, &b, 1) ? b.len : 0;
    out->to = *to, out->peer = s->peer;
}

// ---------------- public API ----------------

int axis_device_init(axis_device *d, const uint8_t priv[32], size_t max_peers) {
    memset(d, 0, sizeof *d);
    if (axis_identity_init(&d->id, priv)) return -1;
    axis_hash(d->cookie_key, "cookie--", 8, d->id.pub, 32);
    axis_randombytes((uint8_t *)&d->cookie_nonce, sizeof d->cookie_nonce);
    d->maxpeers = max_peers;
    d->peers = calloc(max_peers ? max_peers : 1, sizeof *d->peers);
    size_t need = (max_peers + 1) * (AXIS_PEER_SLOTS + 1) * 2, cap = 64;
    while (cap < need) cap <<= 1;
    d->index_cap = cap;
    d->index = calloc(cap, sizeof *d->index);
    return d->peers && d->index ? 0 : -1;
}

void axis_device_free(axis_device *d) {
    for (size_t i = 0; i < d->npeers; i++) {
        for (int k = 0; k < AXIS_PEER_SLOTS; k++) slot_wipe(d, &d->peers[i].slots[k]);
        axis_peer_wipe(&d->peers[i].hs);
    }
    if (d->peers) axis_wipe(d->peers, d->maxpeers * sizeof *d->peers), free(d->peers);
    free(d->index);
    axis_wipe(d, sizeof *d);
}

axis_dpeer *axis_device_add_peer(axis_device *d, const uint8_t pub[32], const uint8_t psk[32], const axis_endpoint *ep) {
    if (d->npeers == d->maxpeers || !memcmp(pub, d->id.pub, 32)) return NULL;
    for (size_t i = 0; i < d->npeers; i++)
        if (!memcmp(d->peers[i].hs.pub, pub, 32)) return NULL;
    axis_dpeer *p = &d->peers[d->npeers];
    memset(p, 0, sizeof *p);
    if (axis_peer_init(&p->hs, &d->id, pub, psk)) return NULL;
    axis_hash(p->cookie_key, "cookie--", 8, pub, 32);
    if (ep) set_ep(p, ep);
    d->npeers++;
    return p;
}

static axis_dpeer *find_peer(axis_device *d, const uint8_t pub[32]) {
    for (size_t i = 0; i < d->npeers; i++)
        if (!memcmp(d->peers[i].hs.pub, pub, 32)) return &d->peers[i];
    return NULL;
}

static uint32_t le32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

axis_dpeer *axis_device_control(axis_device *d, uint64_t now, int under_load, const uint8_t *msg, size_t len,
                                const axis_endpoint *from, axis_out *out, int *rc) {
    out->len = 0;
    int t = axis_msg_type(msg, len);
    *rc = AXIS_HS_EFORMAT;
    if (t == AXIS_MSG_HELLO) { // stateless: answer with a biscuit, remember nothing
        if (!mac1_ok(d, msg, AXIS_HS1_MAC1)) return *rc = AXIS_HS_EMAC1, NULL;
        if (!cookie_gate(d, now, under_load, msg, AXIS_HS1_MAC1, from, out)) return *rc = AXIS_HS_ECOOKIE, NULL;
        axis_biscuits_rotate(&d->biscuits, now);
        if ((*rc = axis_hs2_create(&d->id, &d->biscuits, ix_new(d), msg, len, out->msg))) return NULL;
        out->to = *from, out->len = AXIS_HS2_LEN, out->peer = NULL;
        return NULL;
    }
    if (t == AXIS_MSG_RESP) { // initiator: msg3 and the new keys (unconfirmed)
        axis_index_entry *e = ix_find(d, le32(msg + 8));
        if (!e || e->kind != IX_PENDING) return *rc = AXIS_HS_ESTATE, NULL;
        axis_dpeer *p = e->ptr;
        axis_session_keys k;
        uint8_t m3[AXIS_HS3_LEN];
        if ((*rc = axis_hs2_consume(&d->id, &p->hs, msg, len, m3, &k))) return NULL;
        ix_del(d, k.local_index);
        axis_slot *s = install(d, p, &k, now, 1);
        axis_wipe(&k, sizeof k);
        if (!s) return *rc = AXIS_HS_ECRYPTO, NULL;
        p->next = s, p->conf_pending = 1;
        put_mac2(p, m3, AXIS_HS3_MAC1 + 16, now);
        remember(p, m3, AXIS_HS3_LEN, AXIS_HS3_MAC1, now);
        memcpy(out->msg, m3, AXIS_HS3_LEN);
        out->to = p->ep, out->len = AXIS_HS3_LEN, out->peer = p;
        return NULL; // msg2 is not authenticated: nothing about the peer is confirmed yet
    }
    if (t == AXIS_MSG_CONF) {
        if (!mac1_ok(d, msg, AXIS_HS3_MAC1)) return *rc = AXIS_HS_EMAC1, NULL;
        uint64_t no;
        axis_hs3_biscuit_no(msg, len, &no);
        if (!axis_replay_check(&d->biscuit_seen, no)) { // a retransmission of an accepted msg3: confirm again, no DH
            axis_index_entry *e = ix_find(d, le32(msg + 8));
            axis_slot *s = e && e->kind == IX_SLOT ? e->ptr : NULL;
            if (s && s->kp.remote_index == le32(msg + 4) && alive(s, now)) confirm(s, from, out);
            return *rc = AXIS_HS_EREPLAY, NULL;
        }
        if (!cookie_gate(d, now, under_load, msg, AXIS_HS3_MAC1, from, out)) return *rc = AXIS_HS_ECOOKIE, NULL;
        axis_hs3 r;
        if ((*rc = axis_hs3_open(&d->id, &d->biscuits, msg, len, &r))) return NULL;
        axis_dpeer *p = find_peer(d, r.peer_pub);
        if (!p || ix_find(d, r.sidr)) { axis_wipe(&r, sizeof r); d->stat_rejected++; return *rc = AXIS_HS_EAUTH, NULL; }
        axis_session_keys k;
        if ((*rc = axis_hs3_finish(&d->id, &p->hs, &r, &k))) return NULL;
        axis_replay_commit(&d->biscuit_seen, no);
        axis_slot *s = install(d, p, &k, now, 0);
        axis_wipe(&k, sizeof k);
        if (!s) return *rc = AXIS_HS_ECRYPTO, NULL;
        p->prev = p->cur, p->cur = s; // the initiator proved it holds the key
        set_ep(p, from);              // authenticated
        confirm(s, from, out);
        return p;
    }
    if (t == AXIS_MSG_COOKIE) { // unauthenticated by design: changes nothing but our next mac2
        axis_index_entry *e = ix_find(d, le32(msg + 4));
        if (!e) return *rc = AXIS_HS_ESTATE, NULL;
        axis_dpeer *p = e->kind == IX_PENDING ? (axis_dpeer *)e->ptr : e->kind == IX_SLOT ? ((axis_slot *)e->ptr)->peer : NULL;
        if (!p || (e->kind == IX_SLOT && !(p->conf_pending && p->next == e->ptr))) return *rc = AXIS_HS_ESTATE, NULL;
        uint64_t n = 0;
        for (int i = 7; i >= 0; i--) n = n << 8 | msg[8 + i];
        uint8_t c[16];
        axis_aead a;
        axis_aead_init(&a, p->cookie_key);
        int bad = axis_aead_open(&a, n, p->sent_mac1, 16, c, msg + 16, 16, msg + 32);
        axis_aead_wipe(&a);
        if (bad) return *rc = AXIS_HS_EAUTH, NULL;
        memcpy(p->cookie, c, 16), p->cookie_ns = now ? now : 1;
        resend(p, now, out); // the same msg1 / msg3, now with mac2
        *rc = AXIS_HS_OK;
        return NULL;
    }
    return NULL;
}

axis_keypair *axis_device_rx(axis_device *d, uint32_t idx, uint64_t now, axis_dpeer **peer) {
    axis_index_entry *e = ix_find(d, idx);
    if (!e || e->kind != IX_SLOT) return NULL;
    axis_slot *s = e->ptr;
    if (!alive(s, now)) return NULL;
    *peer = s->peer;
    atomic_fetch_add_explicit(&s->refs, 1, memory_order_relaxed);
    return &s->kp;
}

void axis_keypair_put(axis_keypair *kp) {
    axis_slot *s = (axis_slot *)((char *)kp - offsetof(axis_slot, kp));
    atomic_fetch_sub_explicit(&s->refs, 1, memory_order_release);
}

static void maintain(axis_device *d, uint64_t now) {
    if (d->biscuits.key_ns) axis_biscuits_rotate(&d->biscuits, now); // a biscuit key lives <= 2 x 120 s
    if (d->cookie_secret_ns) rotate_cookie_secret(d, now);
    for (size_t i = 0; i < d->npeers; i++) {
        axis_dpeer *p = &d->peers[i];
        for (int k = 0; k < AXIS_PEER_SLOTS; k++) {
            axis_slot *s = &p->slots[k];
            if (!s->in_use || alive(s, now) || held(s)) continue;
            if (p->cur == s) p->cur = NULL; // expired keys are useless: forget them now
            if (p->prev == s) p->prev = NULL;
            if (p->next == s) p->next = NULL, p->conf_pending = 0;
            slot_wipe(d, s);
        }
    }
}

void axis_device_rx_ok(axis_device *d, axis_dpeer *p, axis_keypair *kp, const axis_endpoint *from, uint64_t now, int data) {
    if (from) set_ep(p, from); // NULL: confirm only, the source address is not the peer's (D007 lanes >= 1)
    p->unanswered_ns = 0;      // the peer is alive
    if (data) p->last_rx_data_ns = now ? now : 1;
    if (p->next && &p->next->kp == kp) { // the responder answered under the new key: confirmed
        p->prev = p->cur, p->cur = p->next, p->next = NULL;
        p->conf_pending = 0, p->attempt_start_ns = 0;
    }
}

axis_keypair *axis_device_tx(axis_device *d, axis_dpeer *p, uint64_t now, axis_out *out) {
    out->len = 0;
    axis_slot *c = alive(p->cur, now) ? p->cur : NULL;
    int due = !c && !p->conf_pending;
    if (c) {
        uint64_t age = now - c->born_ns;
        due = (c->we_initiated && age >= AXIS_REKEY_AFTER_TIME_NS) || age >= AXIS_TAKEOVER_TIME_NS ||
              axis_keypair_tx_used(&c->kp) >= AXIS_REKEY_AFTER_MESSAGES;
    }
    if (due) initiate(d, p, now, out);
    if (c) { // the caller sends data now
        atomic_fetch_add_explicit(&c->refs, 1, memory_order_relaxed);
        p->last_tx_ns = now;
        if (!p->unanswered_ns) p->unanswered_ns = now ? now : 1;
    }
    // never send under an unconfirmed key: before the responder answers under it, an active
    // attacker could have played the responder, and a later leak of its static key would expose
    // that data (formal/axis_hs3.pvm, -DFS -DEARLY_DATA; D005 section 6)
    return c ? &c->kp : NULL;
}

static void peer_tick(axis_device *d, axis_dpeer *p, uint64_t now, axis_out *out) {
    out->len = 0;
    if (!p->hs.stage && !p->conf_pending) { // no handshake in flight: liveness of the current key
        if (!p->have_ep) return;
        axis_slot *c = alive(p->cur, now) ? p->cur : NULL;
        if (p->keepalive_ns && now - p->last_tx_ns >= p->keepalive_ns) {
            // persistent keepalive behaves like data: no key (or a key due for rekey) => handshake
            if (!c || (c->we_initiated && now - c->born_ns >= AXIS_REKEY_AFTER_TIME_NS) || now - c->born_ns >= AXIS_TAKEOVER_TIME_NS) {
                initiate(d, p, now, out);
                if (out->len) { p->last_tx_ns = now; return; }
            }
            if (c) { confirm(c, &p->ep, out), p->last_tx_ns = now; return; }
            return;
        }
        if (!c) return;
        if (p->unanswered_ns && now - p->unanswered_ns >= AXIS_KEEPALIVE_NS + AXIS_REKEY_TIMEOUT_NS) {
            p->unanswered_ns = 0; // data went out for 15 s and nothing came back: new handshake
            initiate(d, p, now, out);
            return;
        }
        if (p->last_rx_data_ns > p->last_tx_ns && now - p->last_rx_data_ns >= AXIS_KEEPALIVE_NS) {
            confirm(c, &p->ep, out); // passive keepalive: not data, so it arms no dead-peer timer
            p->last_tx_ns = now;
        }
        return;
    }
    if (now - p->last_sent_ns < AXIS_REKEY_TIMEOUT_NS) return;
    if (now - p->attempt_start_ns >= AXIS_REKEY_ATTEMPT_TIME_NS) { // give up until there is data again
        cancel_pending(d, p);
        p->conf_pending = 0, p->attempt_start_ns = 0;
        return;
    }
    if (p->conf_pending) resend(p, now, out); // msg3 lost, or its confirmation lost
    else initiate(d, p, now, out);           // no msg2: a fresh msg1
}

void axis_device_tick(axis_device *d, uint64_t now, axis_emit emit, void *ctx) {
    maintain(d, now);
    for (size_t i = 0; i < d->npeers; i++) {
        axis_out o;
        peer_tick(d, &d->peers[i], now, &o);
        if (o.len) emit(ctx, &o);
    }
}
