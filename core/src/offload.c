#include <string.h>

#include "axis/offload.h"

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "offload.c assumes a little-endian host (virtio_net_hdr and checksum folding)"
#endif

// ---- Internet checksum: sum memory as native words, store the folded result natively ----
// (one's complement addition is byte-order independent when loads and the store agree)

static uint64_t sum(const uint8_t *p, size_t n, uint64_t s) {
    for (; n >= 8; p += 8, n -= 8) {
        uint64_t v;
        memcpy(&v, p, 8);
        s += (v & 0xffffffffu) + (v >> 32);
    }
    if (n >= 4) { uint32_t v; memcpy(&v, p, 4); s += v; p += 4; n -= 4; }
    if (n >= 2) { uint16_t v; memcpy(&v, p, 2); s += v; p += 2; n -= 2; }
    if (n) s += p[0]; // lone last byte = high byte of a network-order word = low byte natively
    return s;
}

static uint16_t fold(uint64_t s) {
    s = (s & 0xffffffffu) + (s >> 32);
    s = (s & 0xffffffffu) + (s >> 32);
    s = (s & 0xffff) + (s >> 16);
    s = (s & 0xffff) + (s >> 16);
    return (uint16_t)s;
}

uint16_t axis_csum(const uint8_t *p, size_t n, uint32_t seed) { return fold(sum(p, n, seed)); }

static void store_csum(uint8_t *at, uint16_t c) { memcpy(at, &c, 2); }
static uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static void put16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8), p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24), p[1] = (uint8_t)(v >> 16), p[2] = (uint8_t)(v >> 8), p[3] = (uint8_t)v; }

// pseudo-header sum for TCP (proto 6) over l4len bytes; addresses read from the IP header
static uint64_t pseudo(const uint8_t *ip, uint32_t l4len) {
    uint8_t pl[4] = {0, 6, (uint8_t)(l4len >> 8), (uint8_t)l4len};
    uint64_t s = (ip[0] >> 4) == 4 ? sum(ip + 12, 8, 0) : sum(ip + 8, 32, 0);
    return sum(pl, 4, s);
}

static void ip4_csum(uint8_t *ip, size_t ihl) {
    ip[10] = ip[11] = 0;
    store_csum(ip + 10, (uint16_t)~fold(sum(ip, ihl, 0)));
}

#define TCP_FIN 0x01
#define TCP_PSH 0x08
#define TCP_ACK 0x10
#define TCP_CWR 0x80

// ---- send side ----

int axis_gso_split(const axis_vnet_hdr *h, const uint8_t *pkt, size_t len, uint8_t *const *out, uint32_t *outlen,
                   size_t max_out, size_t cap) {
    if (!max_out || len < 20) return -1;
    if (h->gso_type == AXIS_VNET_GSO_NONE) {
        if (len > cap) return -1;
        memcpy(out[0], pkt, len);
        outlen[0] = (uint32_t)len;
        if (h->flags & AXIS_VNET_F_NEEDS_CSUM) {
            // the field already holds the pseudo-header sum; sum from csum_start and invert
            size_t cs = h->csum_start, at = cs + h->csum_offset;
            if (at + 2 > len) return -1;
            uint16_t c = (uint16_t)~fold(sum(out[0] + cs, len - cs, 0));
            if (c == 0 && h->csum_offset == 6) c = 0xffff; // UDP: 0 means "no checksum"
            store_csum(out[0] + at, c);
        }
        return 1;
    }
    uint8_t gso = h->gso_type & 0x7f; // drop the ECN bit
    int v = pkt[0] >> 4;
    size_t iphl;
    if (v == 4 && gso == AXIS_VNET_GSO_TCPV4) {
        iphl = (size_t)(pkt[0] & 15) * 4;
        if (iphl < 20 || pkt[9] != 6) return -1;
    } else if (v == 6 && gso == AXIS_VNET_GSO_TCPV6) {
        iphl = 40;
        if (pkt[6] != 6) return -1; // extension headers: not produced for TSO in practice
    } else {
        return -1;
    }
    if (len < iphl + 20) return -1;
    size_t thl = (size_t)(pkt[iphl + 12] >> 4) * 4, hl = iphl + thl, mss = h->gso_size;
    if (thl < 20 || len < hl || !mss) return -1;
    size_t pay = len - hl, nseg = pay ? (pay + mss - 1) / mss : 1;
    if (nseg > max_out || hl + (pay < mss ? pay : mss) > cap) return -1;
    uint32_t seq0 = be32(pkt + iphl + 4);
    uint16_t id0 = be16(pkt + 4);
    for (size_t i = 0; i < nseg; i++) {
        size_t off = i * mss, pl = pay - off < mss ? pay - off : mss, tl = thl + pl;
        uint8_t *o = out[i], *t = o + iphl;
        memcpy(o, pkt, hl);
        memcpy(o + hl, pkt + hl + off, pl);
        if (v == 4) {
            put16(o + 2, (uint32_t)(iphl + tl));
            put16(o + 4, (uint16_t)(id0 + i));
            ip4_csum(o, iphl);
        } else {
            put16(o + 4, (uint32_t)tl);
        }
        put32(t + 4, seq0 + (uint32_t)off);
        if (i + 1 < nseg) t[13] &= (uint8_t)~(TCP_FIN | TCP_PSH);
        if (i) t[13] &= (uint8_t)~TCP_CWR;
        t[16] = t[17] = 0;
        store_csum(t + 16, (uint16_t)~fold(sum(t, tl, pseudo(o, (uint32_t)tl))));
        outlen[i] = (uint32_t)(hl + pl);
    }
    return (int)nseg;
}

// ---- receive side ----

typedef struct {
    int tcp;        // parsed as TCP over IPv4/IPv6 without options/extension headers
    int ok;         // eligible for coalescing
    uint8_t v;
    uint16_t iphl, hl;
    uint32_t seq, pay;
} pinfo;

static pinfo parse(const uint8_t *p, uint32_t len) {
    pinfo i = {0};
    if (len < 40) return i;
    i.v = p[0] >> 4;
    if (i.v == 4) {
        if ((p[0] & 15) != 5 || p[9] != 6 || be16(p + 2) != len || (be16(p + 6) & 0x3fff)) return i;
        i.iphl = 20;
    } else if (i.v == 6) {
        if (len < 60 || p[6] != 6 || be16(p + 4) + 40u != len) return i;
        i.iphl = 40;
    } else {
        return i;
    }
    const uint8_t *t = p + i.iphl;
    uint32_t thl = (uint32_t)(t[12] >> 4) * 4;
    if (thl < 20 || i.iphl + thl > len) return i;
    i.tcp = 1;
    i.hl = (uint16_t)(i.iphl + thl);
    i.seq = be32(t + 4);
    i.pay = len - i.hl;
    i.ok = i.pay > 0 && (t[13] & ~TCP_PSH) == TCP_ACK;
    return i;
}

static int same_flow(const uint8_t *a, const uint8_t *b, const pinfo *ia, const pinfo *ib) {
    if (ia->v != ib->v) return 0;
    if (ia->v == 4 ? memcmp(a + 12, b + 12, 8) : memcmp(a + 8, b + 8, 32)) return 0;
    return !memcmp(a + ia->iphl, b + ib->iphl, 4); // ports
}

// b may follow a (the group's last member) inside one GSO packet
static int joinable(const uint8_t *a, const uint8_t *b, const pinfo *ia, const pinfo *ib) {
    if (ia->hl != ib->hl) return 0;
    if (ia->v == 4) {
        if (a[1] != b[1] || a[8] != b[8] || ((a[6] ^ b[6]) & 0x40)) return 0; // tos, ttl, DF
    } else {
        if (memcmp(a, b, 4) || a[7] != b[7]) return 0; // tclass/flow label, hop limit
    }
    const uint8_t *ta = a + ia->iphl, *tb = b + ib->iphl;
    if (ta[13] & TCP_PSH) return 0;                       // PSH ends a burst
    if (memcmp(ta + 8, tb + 8, 5) || ta[13] != (tb[13] & ~TCP_PSH) || memcmp(ta + 14, tb + 14, 2)) return 0; // ack, doff, flags, window
    if (memcmp(ta + 20, tb + 20, ia->hl - ia->iphl - 20u)) return 0; // options (timestamps)
    return 1;
}

#define GRO_OPEN 16

size_t axis_gro(uint8_t *const *pkts, const uint32_t *lens, size_t n, axis_gro_group *g, uint16_t *next) {
    struct { uint16_t grp, last; uint32_t nextseq, total; pinfo li; } open[GRO_OPEN];
    size_t nopen = 0, ng = 0;
    for (size_t i = 0; i < n; i++) {
        next[i] = AXIS_GRO_END;
        pinfo pi = parse(pkts[i], lens[i]);
        if (pi.tcp) {
            for (size_t k = 0; k < nopen; k++) {
                if (!same_flow(pkts[open[k].last], pkts[i], &open[k].li, &pi)) continue;
                axis_gro_group *gr = &g[open[k].grp];
                if (pi.ok && gr->count < 64 && pi.seq == open[k].nextseq && pi.pay <= gr->vh.gso_size &&
                    open[k].li.pay == gr->vh.gso_size && open[k].total + pi.pay <= 65535 &&
                    joinable(pkts[open[k].last], pkts[i], &open[k].li, &pi)) {
                    next[open[k].last] = (uint16_t)i;
                    gr->count++;
                    open[k].last = (uint16_t)i;
                    open[k].nextseq += pi.pay;
                    open[k].total += pi.pay;
                    open[k].li = pi;
                    goto done;
                }
                open[k] = open[--nopen]; // same flow but cannot extend: close to keep order
                break;
            }
        }
        g[ng] = (axis_gro_group){.head = (uint16_t)i, .count = 1};
        if (pi.ok) {
            g[ng].vh.gso_size = (uint16_t)pi.pay;
            g[ng].hdrlen = pi.hl;
            if (nopen == GRO_OPEN) open[0] = open[--nopen];
            open[nopen++] = (__typeof__(open[0])){(uint16_t)ng, (uint16_t)i, pi.seq + pi.pay, pi.hl + pi.pay, pi};
        }
        ng++;
    done:;
    }
    for (size_t k = 0; k < ng; k++) {
        axis_gro_group *gr = &g[k];
        if (gr->count == 1) {
            gr->vh = (axis_vnet_hdr){0};
            continue;
        }
        uint8_t *p = pkts[gr->head];
        pinfo hi = parse(p, lens[gr->head]);
        uint32_t pay = 0;
        uint16_t last = gr->head;
        for (uint16_t j = gr->head; j != AXIS_GRO_END; j = next[j]) pay += lens[j] - gr->hdrlen, last = j;
        uint8_t *t = p + hi.iphl;
        uint32_t tl = gr->hdrlen - hi.iphl + pay;
        if (hi.v == 4) {
            put16(p + 2, hi.iphl + tl);
            ip4_csum(p, hi.iphl);
        } else {
            put16(p + 4, tl);
        }
        t[13] |= pkts[last][hi.iphl + 13] & TCP_PSH;
        t[16] = t[17] = 0;
        store_csum(t + 16, fold(pseudo(p, tl))); // CHECKSUM_PARTIAL: field holds the pseudo-header sum
        gr->vh = (axis_vnet_hdr){.flags = AXIS_VNET_F_NEEDS_CSUM,
                                 .gso_type = hi.v == 4 ? AXIS_VNET_GSO_TCPV4 : AXIS_VNET_GSO_TCPV6,
                                 .hdr_len = gr->hdrlen,
                                 .gso_size = gr->vh.gso_size,
                                 .csum_start = hi.iphl,
                                 .csum_offset = 16};
    }
    return ng;
}
