// AXIS allowed IPs (cryptokey routing, spec section 8.6): each peer owns a set of inner
// prefixes. Sending: the longest prefix matching an inner packet's destination selects the
// peer. Receiving: after authentication, the longest prefix matching the inner source must
// belong to the peer whose key opened the packet; otherwise the packet is dropped.
// A sorted list (longest prefix first) with a linear scan: fine for tens of peers.
#pragma once
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t addr[16]; // IPv4 in the first 4 bytes
    uint8_t bits, v6;
    void *peer;
} axis_aip_entry;

typedef struct {
    axis_aip_entry *e;
    size_t n, cap;
} axis_aip;

// "10.0.0.0/24", "10.0.0.5" (= /32), "fd00::/64", "::/0". 0 on success, -1 bad prefix.
int axis_aip_add(axis_aip *t, const char *cidr, void *peer);
void axis_aip_free(axis_aip *t);
// Peer owning the inner packet's destination (src = 0) or source (src = 1); NULL if none or
// not an IP packet.
void *axis_aip_lookup(const axis_aip *t, const uint8_t *ip, size_t len, int src);
