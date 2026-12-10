// AXIS segmentation offload helpers: pure packet surgery, no I/O.
//
// Send side: a TUN device with TSO hands us one large TCP packet (up to 64 KB) plus a
// virtio_net_hdr; axis_gso_split cuts it into wire-sized IP packets with valid checksums,
// one syscall instead of ~45 (E011: the per-packet TUN syscall was the bottleneck).
// Receive side: axis_gro coalesces consecutive segments of the same TCP flow back into one
// large packet + virtio_net_hdr, so the kernel stack runs once per burst.
#pragma once
#include <stddef.h>
#include <stdint.h>

// struct virtio_net_hdr (legacy, 10 bytes, host byte order on little-endian hosts)
typedef struct {
    uint8_t flags;
    uint8_t gso_type;
    uint16_t hdr_len;
    uint16_t gso_size;
    uint16_t csum_start;
    uint16_t csum_offset;
} axis_vnet_hdr;
#define AXIS_VNET_HDR_LEN 10
#define AXIS_VNET_F_NEEDS_CSUM 1
#define AXIS_VNET_GSO_NONE 0
#define AXIS_VNET_GSO_TCPV4 1
#define AXIS_VNET_GSO_TCPV6 4

// Splits pkt (an IP packet as read after the vnet header) into IP packets of at most
// gso_size payload. Segment i is written to out[i] (capacity cap each) and its length to
// outlen[i]. Returns the number of segments, or -1 if the packet is malformed, needs more
// than max_out segments, or a segment would not fit in cap.
int axis_gso_split(const axis_vnet_hdr *h, const uint8_t *pkt, size_t len, uint8_t *const *out, uint32_t *outlen,
                   size_t max_out, size_t cap);

// One output packet of axis_gro: the head packet (its headers rewritten in place when
// count > 1) followed by the payloads of the next count-1 packets along next[].
typedef struct {
    axis_vnet_hdr vh;
    uint16_t head, count;
    uint16_t hdrlen; // IP + TCP header length: payload offset inside each follower
} axis_gro_group;
#define AXIS_GRO_END 0xffff

// Coalesces n decrypted IP packets (pkts[i], lens[i]) into groups, in order of their first
// packet; per-flow order is preserved. next[i] chains the members of a group. Returns the
// number of groups (<= n).
size_t axis_gro(uint8_t *const *pkts, const uint32_t *lens, size_t n, axis_gro_group *groups, uint16_t *next);

// Internet checksum helpers (exposed for tests).
uint16_t axis_csum(const uint8_t *p, size_t n, uint32_t seed);
