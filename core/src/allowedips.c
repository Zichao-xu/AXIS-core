// Allowed IPs: longest-prefix match over a list kept sorted by prefix length (spec 8.6).
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "axis/allowedips.h"

static void mask(uint8_t a[16], int bits, int bytes) {
    for (int i = 0; i < bytes; i++) {
        int keep = bits - 8 * i;
        a[i] &= keep >= 8 ? 0xff : keep <= 0 ? 0 : (uint8_t)(0xff << (8 - keep));
    }
}

int axis_aip_add(axis_aip *t, const char *cidr, void *peer) {
    char s[64];
    snprintf(s, sizeof s, "%s", cidr);
    char *slash = strchr(s, '/');
    if (slash) *slash++ = 0;
    axis_aip_entry x = {.peer = peer};
    if (inet_pton(AF_INET, s, x.addr) == 1) x.v6 = 0;
    else if (inet_pton(AF_INET6, s, x.addr) == 1) x.v6 = 1;
    else return -1;
    int max = x.v6 ? 128 : 32;
    char *end;
    long b = slash ? strtol(slash, &end, 10) : max;
    if ((slash && (*end || end == slash)) || b < 0 || b > max) return -1;
    x.bits = (uint8_t)b;
    mask(x.addr, x.bits, x.v6 ? 16 : 4);
    if (t->n == t->cap) {
        size_t c = t->cap ? 2 * t->cap : 8;
        axis_aip_entry *e = realloc(t->e, c * sizeof *e);
        if (!e) return -1;
        t->e = e, t->cap = c;
    }
    size_t i = t->n; // insert keeping longest prefix first; an equal prefix replaces (last wins)
    for (size_t k = 0; k < t->n; k++)
        if (t->e[k].v6 == x.v6 && t->e[k].bits == x.bits && !memcmp(t->e[k].addr, x.addr, 16)) { t->e[k].peer = peer; return 0; }
    while (i > 0 && t->e[i - 1].bits < x.bits) t->e[i] = t->e[i - 1], i--;
    t->e[i] = x, t->n++;
    return 0;
}

void axis_aip_free(axis_aip *t) {
    free(t->e);
    memset(t, 0, sizeof *t);
}

void *axis_aip_lookup(const axis_aip *t, const uint8_t *ip, size_t len, int src) {
    uint8_t a[16] = {0};
    int v6;
    if (len >= 20 && ip[0] >> 4 == 4) v6 = 0, memcpy(a, ip + (src ? 12 : 16), 4);
    else if (len >= 40 && ip[0] >> 4 == 6) v6 = 1, memcpy(a, ip + (src ? 8 : 24), 16);
    else return NULL;
    for (size_t i = 0; i < t->n; i++) {
        const axis_aip_entry *e = &t->e[i];
        if (e->v6 != v6) continue;
        uint8_t m[16];
        memcpy(m, a, 16);
        mask(m, e->bits, v6 ? 16 : 4);
        if (!memcmp(m, e->addr, v6 ? 16 : 4)) return e->peer;
    }
    return NULL;
}
