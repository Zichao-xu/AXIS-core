// axis-tun: AXIS tunnel (spec docs/spec/axis-v1.md) over the device layer: one identity, peers
// with allowed IPs, handshakes on demand, rekeys, cookies, keepalives.
//
// One data path on every platform (PRINCIPLES 9): lane l = TUN queue l -> source thread ->
// [seal: inline or by a free pool worker (D007)] -> ordered UDP send on socket l; receive:
// socket r -> source thread -> [open: inline or pool] -> ordered TUN write. Platform
// differences live only in the seven I/O functions of the "platform" section: Linux adds a
// multi-queue TUN with TSO/GRO offload (E011), UDP GSO/GRO, recvmmsg/sendmmsg and a
// reuseport group steered by lane; macOS has one utun queue, so one lane.
//
//   axis-tun genkey FILE      # new identity: private key to FILE (0600), prints the public key
//   axis-tun pubkey FILE      # prints the public key of FILE
//   axis-tun -k FILE -K PUB[@HOST:PORT][=PREFIX[,PREFIX...]] [-K ...] [-s PSK_FILE] [-l PORT]
//            [-L] [-j LANES] [-c WORKERS] [-A SECONDS] -a LOCAL_IP -P PEER_IP
//     HOST may be [IPv6]; sockets are dual-stack. -L: always "under load" (forces cookies).
//     -j / -c: lanes / crypto workers (default from the core count). -A: persistent keepalive.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "axis/allowedips.h"
#include "axis/dataplane.h"
#include "axis/device.h"
#include "axis/offload.h"
#include "pipe.h"

// Every constant has a source (PRINCIPLES 10).
#define MTU 1420     // 1500 - 40 (IPv6) - 8 (UDP) - 32 (AXIS header + tag)
#define BUFSZ 2048   // one wire packet: >= MTU + 32
#define BURST 65536  // largest IP datagram = largest TSO read / UDP GRO burst
#define TXSEGS 256   // two BURST reads cut at the smallest MSS we accept (536): 2 x 123
#define GROSEGS 64   // the kernel merges at most 64 datagrams into one UDP GRO burst
#define RXJPKT 512   // packets per receive job ...
#define RJ (AXIS_REPLAY_BITS / RXJPKT / 2) // ... and jobs in flight per source: the pool may open
                                           // them out of order, so all must fit half a window
#define RXJGRO (RXJPKT / GROSEGS) // messages per receive while GRO merges (8 x 64 KB)
#define RXJMSG 64    // messages per receive otherwise (one packet each)
#define MAXL AXIS_LANES
#define THREADS_PER_LANE 4 // a lane at full rate keeps ~4 hardware threads busy: its send and
                           // receive sources and the kernel work of both (E012 R4, D007)

#define ADD(x, v) __atomic_fetch_add(&(x), (v), __ATOMIC_RELAXED) // stats shared by threads
#define ST_CONTROL 200 // a handshake / cookie message, consumed
#define ST_SPOOF 201   // authenticated, but the inner source belongs to another peer (spec 8.6)

static volatile sig_atomic_t g_stop;
static volatile int g_pool_stop;
static void on_sig(int s) { (void)s; g_stop = 1; }
static void die(const char *m) { perror(m); exit(1); }

typedef struct {
    axis_device dev;
    pthread_mutex_t smu; // guards dev
    axis_aip aip;        // allowed IPs (spec 8.6)
    int npeers, force_load, offload, gso, gro;
    int L, C;            // lanes, crypto workers
    int tfq[MAXL], rs[MAXL], ss[MAXL]; // per lane: TUN queue, receiving socket, sending socket
    int us;              // handshakes, cookies, keepalives and lane 0 leave from here
    uint64_t load_t0, load_n, load_limit, last_tick;
    uint64_t tx_pk, tx_by, tx_drop, tx_rd, tx_nokey, tx_noroute, rx_pk, rx_by, rx_bad, rx_msg, rx_wr, hs_ok, hs_bad, hs_sent,
        ck_sent, ck_rx, rx_spoof;
} tun_ctx;

typedef struct { axis_keypair *kp; axis_dpeer *dp; struct sockaddr_in6 to; size_t off, n; } run_t;

// ---------------------------------------------------------------------------------------
// platform: TUN, interface, sockets, and the four I/O calls. Nothing else differs.
// ---------------------------------------------------------------------------------------
#if defined(__linux__)
#include <linux/filter.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <netinet/udp.h>
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef SO_ATTACH_REUSEPORT_CBPF
#define SO_ATTACH_REUSEPORT_CBPF 51
#endif
#define TUN_QUEUES MAXL
typedef struct { // send scratch: GSO bursts
    struct mmsghdr mh[TXSEGS];
    struct iovec iv[TXSEGS];
    union { char buf[CMSG_SPACE(sizeof(uint16_t))]; struct cmsghdr a; } cm[TXSEGS];
} txio;
typedef struct { // receive scratch
    struct mmsghdr mh[RXJMSG];
    struct iovec iv[RXJMSG];
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr a; } cm[RXJMSG];
    axis_gro_group grp[RXJPKT];
    uint16_t next[RXJPKT];
    struct iovec wv[GROSEGS + 2];
} rxio;
#else
#include <net/if_utun.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#define TUN_QUEUES 1 // utun: one queue, so one lane
typedef struct { char unused; } txio;
typedef struct { char unused; } rxio;
#endif

typedef struct {
    pjob h;
    tun_ctx *c;
    int lane;
    size_t nruns;
    run_t run[16];
    uint8_t mem[TXSEGS][BUFSZ];
    uint32_t lens[TXSEGS];
    int16_t peer[TXSEGS];
    axis_buf bufs[TXSEGS];
    txio io;
} txjob;

typedef struct {
    pjob h;
    tun_ctx *c;
    int r;
    size_t n, nruns;
    run_t run[64];
    uint8_t mem[RXJGRO * BURST];      // 8 x 64 KB while GRO merges, else 64 x 2 KB
    uint8_t *mbase[RXJMSG];           // received datagrams: start, length, GRO segment size
    uint32_t mlen[RXJMSG], mseg[RXJMSG];
    struct sockaddr_in6 from[RXJMSG];
    axis_buf bufs[RXJPKT];
    uint8_t st[RXJPKT], src[RXJPKT], q[RXJPKT];
    uint8_t *pk[RXJPKT];
    uint32_t pl[RXJPKT];
    rxio io;
} rxjob;

static int wait_in(int fd) {
    struct pollfd p = {.fd = fd, .events = POLLIN};
    int r = poll(&p, 1, 500);
    if (r < 0 && errno != EINTR) die("poll");
    return r > 0;
}

static int run(const char *cmd) {
    int rc = system(cmd);
    if (rc != 0) fprintf(stderr, "axis-tun: command failed (%d): %s\n", rc, cmd);
    return rc;
}

// one dual-stack socket family for everything: IPv4 peers appear as ::ffff:a.b.c.d, so an
// endpoint is always a sockaddr_in6 (28 bytes = AXIS_ENDPOINT_MAX)
static int udp6_socket(tun_ctx *c) {
    int s = socket(AF_INET6, SOCK_DGRAM, 0), off = 0, big = 8 << 20;
    if (s < 0) die("socket(AF_INET6)");
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off);
#if defined(__linux__)
    int one = 1;
    if (setsockopt(s, SOL_SOCKET, SO_RCVBUFFORCE, &big, sizeof big)) setsockopt(s, SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    if (setsockopt(s, SOL_SOCKET, SO_SNDBUFFORCE, &big, sizeof big)) setsockopt(s, SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
    c->gro = setsockopt(s, SOL_UDP, UDP_GRO, &one, sizeof one) == 0;
#else
    (void)c;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, &big, sizeof big), setsockopt(s, SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
#endif
    return s;
}

#if defined(__linux__)
// (1) TUN: one fd per lane on a multi-queue device; the kernel spreads inner flows over them
static void tun_open(tun_ctx *c, char *name, size_t nlen) {
    struct ifreq ifr = {0};
    strncpy(ifr.ifr_name, "axis%d", IFNAMSIZ - 1);
    for (int q = 0; q < c->L; q++) {
        int f = open("/dev/net/tun", O_RDWR);
        if (f < 0) die("/dev/net/tun");
        ifr.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_VNET_HDR | (c->L > 1 ? IFF_MULTI_QUEUE : 0);
        if (ioctl(f, TUNSETIFF, &ifr) < 0) die("TUNSETIFF"); // fills in the name for the next queues
        int off = ioctl(f, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6) == 0 ? 2 : 1;
        c->offload = q && c->offload < off ? c->offload : off;
        fcntl(f, F_SETFL, fcntl(f, F_GETFL) | O_NONBLOCK);
        c->tfq[q] = f;
    }
    snprintf(name, nlen, "%s", ifr.ifr_name);
}

// (2) interface
static void configure(const char *ifn, const char *addr, const char *peer) {
    char cmd[512];
    snprintf(cmd, sizeof cmd, "(ip addr add %s peer %s dev %s && ip link set %s mtu %d up) 2>/dev/null || ifconfig %s %s pointopoint %s mtu %d up",
             addr, peer, ifn, ifn, MTU, ifn, addr, peer, MTU);
    if (run(cmd)) exit(1);
}

// (3) sockets: a SO_REUSEPORT group on the listening port, one socket per lane; a classic BPF
// program steers data packets by lane (the counter's top byte, D006) and everything else to
// socket 0. Lane 0 sends from the listening port, lanes >= 1 from their own ephemeral port,
// so every lane is its own outer 5-tuple (D007).
static int udp_open(tun_ctx *c, int lport) {
    int port = lport, one = 1;
    for (int r = 0; r < c->L; r++) {
        int s = udp6_socket(c);
        setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
        struct sockaddr_in6 la = {.sin6_family = AF_INET6, .sin6_port = htons((uint16_t)port), .sin6_addr = IN6ADDR_ANY_INIT};
        if (bind(s, (struct sockaddr *)&la, sizeof la) < 0) die("bind");
        socklen_t sl = sizeof la;
        getsockname(s, (struct sockaddr *)&la, &sl);
        port = ntohs(la.sin6_port); // an ephemeral port: the rest of the group joins it
        c->rs[r] = s;
    }
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AXIS_MSG_DATA, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, 0),
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 15),
        BPF_STMT(BPF_ALU | BPF_MOD | BPF_K, (uint32_t)c->L),
        BPF_STMT(BPF_RET | BPF_A, 0),
    };
    struct sock_fprog prog = {.len = sizeof code / sizeof code[0], .filter = code};
    if (c->L > 1 && setsockopt(c->rs[0], SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &prog, sizeof prog))
        fprintf(stderr, "axis-tun: reuseport BPF unavailable (%s): lanes spread by hash\n", strerror(errno));
    c->us = c->ss[0] = c->rs[0];
    for (int l = 1; l < c->L; l++) {
        int s = udp6_socket(c);
        struct sockaddr_in6 la = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_ANY_INIT};
        if (bind(s, (struct sockaddr *)&la, sizeof la) < 0) die("bind");
        c->ss[l] = s;
    }
    c->gso = 1; // probed on first send
    return port;
}

// (4) read TUN queue l into the job: TSO reads cut into wire-sized segments (E011)
static size_t tun_read(tun_ctx *c, int l, txjob *j, int *drained) {
    static uint8_t big[MAXL][AXIS_VNET_HDR_LEN + BURST];
    uint8_t *outs[TXSEGS];
    size_t n = 0;
    *drained = 0;
    for (int i = 0; i < TXSEGS; i++) outs[i] = j->mem[i] + AXIS_HDR_LEN;
    while (TXSEGS - n >= TXSEGS / 2) { // room for one more BURST read
        ssize_t rd = read(c->tfq[l], big[l], sizeof big[l]);
        if (rd <= AXIS_VNET_HDR_LEN) { *drained = 1; break; }
        ADD(c->tx_rd, 1);
        axis_vnet_hdr vh;
        memcpy(&vh, big[l], sizeof vh);
        int k = axis_gso_split(&vh, big[l] + AXIS_VNET_HDR_LEN, (size_t)rd - AXIS_VNET_HDR_LEN, outs + n, j->lens + n, TXSEGS - n,
                               BUFSZ - AXIS_OVERHEAD);
        if (k < 0) { ADD(c->tx_drop, 1); continue; }
        n += (size_t)k;
    }
    return n;
}

// (5) write opened packets to a TUN queue, coalescing TCP back into large writes (E011)
static void tun_write(tun_ctx *c, int fd, rxjob *j, size_t m) {
    if (c->offload < 2) { // vnet header but no offload: one packet per write
        axis_vnet_hdr z = {0};
        for (size_t i = 0; i < m; i++) {
            struct iovec v[2] = {{&z, AXIS_VNET_HDR_LEN}, {j->pk[i], j->pl[i]}};
            if (writev(fd, v, 2) < 0 && errno != EAGAIN) perror("write tun");
        }
        return;
    }
    size_t ng = axis_gro(j->pk, j->pl, m, j->io.grp, j->io.next);
    ADD(c->rx_wr, ng);
    for (size_t k = 0; k < ng; k++) {
        int w = 0;
        axis_gro_group *g = &j->io.grp[k];
        j->io.wv[w++] = (struct iovec){&g->vh, AXIS_VNET_HDR_LEN};
        j->io.wv[w++] = (struct iovec){j->pk[g->head], j->pl[g->head]};
        for (uint16_t x = j->io.next[g->head]; x != AXIS_GRO_END; x = j->io.next[x])
            j->io.wv[w++] = (struct iovec){j->pk[x] + g->hdrlen, j->pl[x] - g->hdrlen};
        if (writev(fd, j->io.wv, w) < 0 && errno != EAGAIN) perror("write tun");
    }
}

// (6) receive a batch of datagrams (UDP GRO bursts while the kernel really merges them)
static int udp_recv(tun_ctx *c, int s, rxjob *j, int *coalescing) {
    size_t nmsg = *coalescing ? RXJGRO : RXJMSG, msz = *coalescing ? BURST : BUFSZ;
    for (size_t i = 0; i < nmsg; i++) {
        j->io.iv[i] = (struct iovec){j->mem + i * msz, msz};
        j->io.mh[i] = (struct mmsghdr){.msg_hdr = {.msg_name = &j->from[i], .msg_namelen = sizeof j->from[i], .msg_iov = &j->io.iv[i],
                                                   .msg_iovlen = 1, .msg_control = j->io.cm[i].buf, .msg_controllen = sizeof j->io.cm[i].buf}};
    }
    int got = recvmmsg(s, j->io.mh, (unsigned)nmsg, MSG_DONTWAIT, NULL), big = 0;
    for (int i = 0; i < got; i++) {
        j->mbase[i] = j->io.iv[i].iov_base, j->mlen[i] = j->io.mh[i].msg_len, j->mseg[i] = j->mlen[i];
        for (struct cmsghdr *h = CMSG_FIRSTHDR(&j->io.mh[i].msg_hdr); h; h = CMSG_NXTHDR(&j->io.mh[i].msg_hdr, h))
            if (h->cmsg_level == SOL_UDP && h->cmsg_type == UDP_GRO) {
                int g;
                memcpy(&g, CMSG_DATA(h), sizeof g);
                if (g > 0) j->mseg[i] = (uint32_t)g;
            }
        big += j->mlen[i] > BUFSZ;
    }
    if (c->gro && got == (int)nmsg) *coalescing = big > 0; // full batches tell whether GRO really merges (E011)
    return got;
}

// (7) send sealed packets: a run of equal sizes, optionally ended by one shorter packet,
// leaves as one UDP GSO burst
static void udp_send(tun_ctx *c, txjob *j, int s, const struct sockaddr_in6 *to, axis_buf *b, size_t n) {
retry:;
    size_t m = 0;
    int gso = c->gso;
    for (size_t i = 0; i < n;) {
        size_t e = i + 1, sz = b[i].len, tot = sz;
        if (gso) {
            while (e < n && e - i < GROSEGS && b[e].len == sz && tot + sz <= BURST - 536) tot += b[e++].len;
            if (e < n && e - i < GROSEGS && b[e].len < sz && tot + b[e].len <= BURST - 536) tot += b[e++].len;
        }
        for (size_t k = i; k < e; k++) j->io.iv[k] = (struct iovec){b[k].data, b[k].len};
        j->io.mh[m] = (struct mmsghdr){.msg_hdr = {.msg_name = (void *)to, .msg_namelen = sizeof *to, .msg_iov = &j->io.iv[i], .msg_iovlen = e - i}};
        if (e - i > 1) {
            struct msghdr *h = &j->io.mh[m].msg_hdr;
            h->msg_control = j->io.cm[m].buf, h->msg_controllen = sizeof j->io.cm[m].buf;
            struct cmsghdr *cmh = CMSG_FIRSTHDR(h);
            cmh->cmsg_level = SOL_UDP, cmh->cmsg_type = UDP_SEGMENT, cmh->cmsg_len = CMSG_LEN(sizeof(uint16_t));
            uint16_t s16 = (uint16_t)sz;
            memcpy(CMSG_DATA(cmh), &s16, sizeof s16);
        }
        m++, i = e;
    }
    for (size_t off = 0; off < m;) {
        int w = sendmmsg(s, j->io.mh + off, (unsigned)(m - off), 0);
        if (w < 0) {
            if (errno == EINTR) continue;
            if (gso && off == 0 && (errno == EIO || errno == EINVAL || errno == ENOPROTOOPT)) {
                c->gso = 0; // no UDP GSO on this path: one packet per message
                fprintf(stderr, "axis-tun: UDP GSO unavailable (%s), falling back\n", strerror(errno));
                goto retry;
            }
            ADD(c->tx_drop, m - off);
            break;
        }
        off += (size_t)w;
    }
}
#else // macOS
#define UTUN_AF 4 // utun prepends a 4-byte address family to every packet

static void tun_open(tun_ctx *c, char *name, size_t nlen) {
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) die("socket(utun)");
    struct ctl_info ci = {0};
    strlcpy(ci.ctl_name, UTUN_CONTROL_NAME, sizeof ci.ctl_name);
    if (ioctl(fd, CTLIOCGINFO, &ci) < 0) die("CTLIOCGINFO");
    struct sockaddr_ctl sc = {.sc_len = sizeof sc, .sc_family = AF_SYSTEM, .ss_sysaddr = AF_SYS_CONTROL, .sc_id = ci.ctl_id, .sc_unit = 0};
    if (connect(fd, (struct sockaddr *)&sc, sizeof sc) < 0) die("connect(utun)");
    socklen_t l = (socklen_t)nlen;
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &l) < 0) die("UTUN_OPT_IFNAME");
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    c->tfq[0] = fd;
}

static void configure(const char *ifn, const char *addr, const char *peer) {
    char cmd[512];
    snprintf(cmd, sizeof cmd, "ifconfig %s inet %s %s mtu %d up", ifn, addr, peer, MTU);
    if (run(cmd)) exit(1);
}

static int udp_open(tun_ctx *c, int lport) {
    int s = udp6_socket(c);
    struct sockaddr_in6 la = {.sin6_family = AF_INET6, .sin6_port = htons((uint16_t)lport), .sin6_addr = IN6ADDR_ANY_INIT, .sin6_len = sizeof la};
    if (bind(s, (struct sockaddr *)&la, sizeof la) < 0) die("bind");
    socklen_t sl = sizeof la;
    getsockname(s, (struct sockaddr *)&la, &sl);
    c->us = c->rs[0] = c->ss[0] = s;
    return ntohs(la.sin6_port);
}

static size_t tun_read(tun_ctx *c, int l, txjob *j, int *drained) {
    size_t n = 0;
    *drained = 0;
    while (n < TXSEGS) { // read straight into place; the family word lands in the header gap
        ssize_t r = read(c->tfq[l], j->mem[n] + AXIS_HDR_LEN - UTUN_AF, BUFSZ - AXIS_OVERHEAD);
        if (r <= UTUN_AF) { *drained = 1; break; }
        ADD(c->tx_rd, 1);
        j->lens[n++] = (uint32_t)(r - UTUN_AF);
    }
    return n;
}

static void tun_write(tun_ctx *c, int fd, rxjob *j, size_t m) {
    for (size_t i = 0; i < m; i++) {
        uint32_t fam = htonl(j->pk[i][0] >> 4 == 6 ? AF_INET6 : AF_INET);
        struct iovec v[2] = {{&fam, UTUN_AF}, {j->pk[i], j->pl[i]}};
        if (writev(fd, v, 2) < 0 && errno != EAGAIN && errno != ENOBUFS) perror("write tun");
    }
    ADD(c->rx_wr, m);
}

static int udp_recv(tun_ctx *c, int s, rxjob *j, int *coalescing) {
    (void)c, (void)coalescing;
    int got = 0;
    for (; got < RXJMSG; got++) {
        socklen_t fl = sizeof j->from[got];
        j->mbase[got] = j->mem + (size_t)got * BUFSZ;
        ssize_t r = recvfrom(s, j->mbase[got], BUFSZ, MSG_DONTWAIT, (struct sockaddr *)&j->from[got], &fl);
        if (r <= 0) break;
        j->mlen[got] = j->mseg[got] = (uint32_t)r;
    }
    return got;
}

static void udp_send(tun_ctx *c, txjob *j, int s, const struct sockaddr_in6 *to, axis_buf *b, size_t n) {
    (void)j;
    for (size_t i = 0; i < n; i++)
        if (sendto(s, b[i].data, b[i].len, 0, (const struct sockaddr *)to, sizeof *to) < 0) ADD(c->tx_drop, 1);
}
#endif

// ---------------------------------------------------------------------------------------
// keys and control (shared)
// ---------------------------------------------------------------------------------------
static int hexval(int c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }

static int parse_hex(const char *h, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int hi = hexval(h[2 * i]), lo = hi < 0 ? -1 : hexval(h[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return 0;
}

static void load_hex(const char *path, uint8_t *out, size_t n) {
    FILE *f = fopen(path, "r");
    if (!f) die(path);
    char s[256] = {0};
    if (!fgets(s, sizeof s, f)) die("read key");
    fclose(f);
    if (parse_hex(s, out, n)) { fprintf(stderr, "%s must hold %zu hex chars\n", path, 2 * n); exit(1); }
    axis_wipe(s, sizeof s);
}

static void print_hex(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}

// new identity: the private key goes only to the file, the public key to stdout
static int genkey(const char *path) {
    axis_identity id;
    if (axis_identity_generate(&id)) die("randomness");
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) die(path);
    char h[66];
    for (int i = 0; i < 32; i++) snprintf(h + 2 * i, 3, "%02x", id.priv[i]);
    h[64] = '\n';
    if (write(fd, h, 65) != 65) die("write key");
    close(fd);
    axis_wipe(h, sizeof h);
    print_hex(id.pub, 32);
    axis_wipe(&id, sizeof id);
    return 0;
}

static int pubkey(const char *path) {
    uint8_t priv[32];
    axis_identity id;
    load_hex(path, priv, 32);
    if (axis_identity_init(&id, priv)) die("bad key");
    print_hex(id.pub, 32);
    axis_wipe(priv, 32), axis_wipe(&id, sizeof id);
    return 0;
}

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec;
}

static void ep_of(axis_endpoint *e, const struct sockaddr_in6 *sa) {
    memset(e, 0, sizeof *e);
    e->len = sizeof *sa;
    memcpy(e->b, sa, sizeof *sa);
}

static void send_out(void *ctx, const axis_out *o) {
    tun_ctx *c = ctx;
    if (!o->len) return;
    if (sendto(c->us, o->msg, o->len, 0, (const struct sockaddr *)o->to.b, o->to.len) < 0) ADD(c->tx_drop, 1);
    if (o->len == AXIS_HS1_LEN) ADD(c->hs_sent, 1);
}

// inner destination -> peer index by longest prefix (-1: no route)
static int route(tun_ctx *c, const uint8_t *ip, uint32_t len) {
    axis_dpeer *p = axis_aip_lookup(&c->aip, ip, len, 0);
    return p ? (int)(p - c->dev.peers) : -1;
}

// cryptokey routing on receive: every opened non-empty packet must come from an inner source
// the authenticating peer owns
static void source_check(tun_ctx *c, axis_dpeer *p, axis_buf *b, uint8_t *st, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (st[i] == AXIS_OK && b[i].len && axis_aip_lookup(&c->aip, b[i].data + AXIS_HDR_LEN, b[i].len, 1) != p)
            st[i] = ST_SPOOF, ADD(c->rx_spoof, 1);
}

// keypair (holding a reference) and endpoint for sending to peer i; may start a handshake
static axis_keypair *peer_tx(tun_ctx *c, int i, struct sockaddr_in6 *to) {
    axis_out o;
    pthread_mutex_lock(&c->smu);
    axis_dpeer *p = &c->dev.peers[i];
    axis_keypair *kp = axis_device_tx(&c->dev, p, now_ns(), &o);
    int have = p->have_ep;
    if (have) memcpy(to, p->ep.b, sizeof *to);
    pthread_mutex_unlock(&c->smu);
    send_out(c, &o);
    if (kp && !have) axis_keypair_put(kp), kp = NULL;
    return kp;
}

// "under load": handshake messages arrive faster than half of what this core can answer
// (measured at start), or forced with -L
static int under_load(tun_ctx *c, uint64_t now) {
    if (now - c->load_t0 >= 1000000000ULL) c->load_t0 = now, c->load_n = 0;
    return c->force_load || ++c->load_n > c->load_limit;
}

// handshake messages per second this core can answer: time the responder's two steps
static uint64_t handshake_capacity(void) {
    axis_identity a, b;
    axis_peer pa, pb;
    axis_biscuits bis = {0};
    uint8_t m1[AXIS_HS1_LEN], m2[AXIS_HS2_LEN], m3[AXIS_HS3_LEN];
    axis_session_keys k;
    if (axis_identity_generate(&a) || axis_identity_generate(&b)) die("randomness");
    axis_peer_init(&pa, &a, b.pub, NULL), axis_peer_init(&pb, &b, a.pub, NULL);
    axis_biscuits_rotate(&bis, 1);
    uint64_t best = UINT64_MAX;
    for (int i = 0; i < 5; i++) {
        axis_hs3 h;
        axis_hs1_create(&pa, (uint32_t)i + 1, m1);
        uint64_t t0 = pipe_ns();
        axis_hs2_create(&b, &bis, 7, m1, sizeof m1, m2);
        uint64_t t1 = pipe_ns();
        axis_hs2_consume(&a, &pa, m2, sizeof m2, m3, &k);
        uint64_t t2 = pipe_ns();
        if (!axis_hs3_open(&b, &bis, m3, sizeof m3, &h)) axis_hs3_finish(&b, &pb, &h, &k);
        uint64_t t = (t1 - t0) + (pipe_ns() - t2);
        if (t < best) best = t;
    }
    axis_wipe(&a, sizeof a), axis_wipe(&b, sizeof b), axis_wipe(&k, sizeof k), axis_wipe(&bis, sizeof bis);
    axis_peer_wipe(&pa), axis_peer_wipe(&pb);
    return 2 * 1000000000ULL / (best ? best : 1); // two messages (hello, conf) per handshake
}

static void control_in(tun_ctx *c, const uint8_t *m, size_t len, const struct sockaddr_in6 *from, uint64_t now) {
    axis_endpoint e;
    ep_of(&e, from);
    axis_out o;
    int rc;
    pthread_mutex_lock(&c->smu);
    axis_device_control(&c->dev, now, under_load(c, now), m, len, &e, &o, &rc);
    pthread_mutex_unlock(&c->smu);
    if (m[0] == AXIS_MSG_COOKIE) ADD(c->ck_rx, rc == 0);
    else if (rc == AXIS_HS_ECOOKIE) ADD(c->ck_sent, 1);
    else if (rc == 0) ADD(c->hs_ok, 1);
    else ADD(c->hs_bad, 1);
    send_out(c, &o);
}

static void ticks(tun_ctx *c) { // once a second: rotation, erasure, retries, keepalives
    uint64_t now = now_ns();
    if (now - c->last_tick < 1000000000ULL) return;
    c->last_tick = now;
    pthread_mutex_lock(&c->smu);
    axis_device_tick(&c->dev, now, send_out, c);
    pthread_mutex_unlock(&c->smu);
}

// ---------------------------------------------------------------------------------------
// the data path (shared): sources, ordered rings, the adaptive crypto pool (D007)
// ---------------------------------------------------------------------------------------
static ppool g_pool;
static pload g_load;
typedef struct { pring r; pjob *slot[RJ]; } src_ring;
static src_ring g_txr[MAXL], g_rxr[MAXL];

// per-thread AEAD copies (a context is not shareable); keyed by keypair and its index, so a
// recycled slot misses and is copied afresh
typedef struct { const axis_keypair *kp; uint32_t idx; int used; axis_aead a; } aead_slot;
static __thread aead_slot t_aead[2][8];
static __thread unsigned t_aead_rr[2];
static axis_aead *aead_for(int rx, axis_keypair *kp) {
    uint32_t idx = rx ? kp->local_index : kp->remote_index;
    aead_slot *s = t_aead[rx];
    for (int i = 0; i < 8; i++)
        if (s[i].used && s[i].kp == kp && s[i].idx == idx) return &s[i].a;
    aead_slot *e = &s[t_aead_rr[rx]++ % 8];
    if (e->used) axis_aead_wipe(&e->a);
    e->used = !axis_aead_copy(&e->a, rx ? &kp->rx : &kp->tx);
    e->kp = kp, e->idx = idx;
    return e->used ? &e->a : (rx ? &kp->rx : &kp->tx);
}

// TUN queue for an inner packet: a symmetric flow hash, so both directions of a flow use the
// same queue; the kernel steers a flow's outgoing packets to the queue its incoming packets
// were written on, which pins every inner flow to one lane on both ends (no reordering)
static int inner_q(const uint8_t *ip, uint32_t len, int L) {
    uint32_t h = 0;
    if (len >= 20 && ip[0] >> 4 == 4) {
        uint32_t s, d;
        memcpy(&s, ip + 12, 4), memcpy(&d, ip + 16, 4);
        h = s ^ d ^ ip[9];
        size_t ihl = (size_t)(ip[0] & 15) * 4;
        if ((ip[9] == 6 || ip[9] == 17) && len >= ihl + 4) h ^= (uint32_t)(ip[ihl] << 8 | ip[ihl + 1]) ^ (uint32_t)(ip[ihl + 2] << 8 | ip[ihl + 3]);
    } else if (len >= 40 && ip[0] >> 4 == 6) {
        for (int i = 0; i < 16; i += 4) {
            uint32_t a, b;
            memcpy(&a, ip + 8 + i, 4), memcpy(&b, ip + 24 + i, 4);
            h ^= a ^ b;
        }
        h ^= ip[6];
        if ((ip[6] == 6 || ip[6] == 17) && len >= 44) h ^= (uint32_t)(ip[40] << 8 | ip[41]) ^ (uint32_t)(ip[42] << 8 | ip[43]);
    }
    h ^= h >> 16, h *= 0x45d9f3b, h ^= h >> 16;
    return (int)(h % (uint32_t)L);
}

static void tx_process(pjob *h) {
    txjob *j = (txjob *)h;
    for (size_t k = 0; k < j->nruns; k++) {
        run_t *u = &j->run[k];
        u->n = axis_seal_batch_on(u->kp, aead_for(0, u->kp), (unsigned)j->lane, j->bufs + u->off, u->n);
    }
}

static void tx_deliver(pjob *h) {
    txjob *j = (txjob *)h;
    tun_ctx *c = j->c;
    for (size_t k = 0; k < j->nruns; k++) {
        run_t *u = &j->run[k];
        uint64_t by = 0;
        for (size_t i = 0; i < u->n; i++) by += j->bufs[u->off + i].len;
        udp_send(c, j, c->ss[j->lane], &u->to, j->bufs + u->off, u->n);
        axis_keypair_put(u->kp);
        ADD(c->tx_pk, u->n), ADD(c->tx_by, by);
    }
    atomic_store_explicit(&h->state, PJ_FREE, memory_order_release);
}

static void *tx_source(void *arg) {
    tun_ctx *c = ((void **)arg)[0];
    int l = (int)(intptr_t)((void **)arg)[1], sat = 0;
    char nm[16];
    snprintf(nm, sizeof nm, "tx%d", l);
    pipe_setname(nm);
    pring *r = &g_txr[l].r;
    while (!g_stop) {
        if (!wait_in(c->tfq[l])) { pload_mark(&g_load, &sat, 0); continue; }
        txjob *j = (txjob *)pring_acquire(r);
        int drained;
        size_t n = tun_read(c, l, j, &drained), bytes = 0, m = 0;
        for (size_t i = 0; i < n; i++) {
            bytes += j->lens[i];
            j->peer[i] = (int16_t)route(c, j->mem[i] + AXIS_HDR_LEN, j->lens[i]);
            if (j->peer[i] < 0) ADD(c->tx_noroute, 1);
        }
        pload_mark(&g_load, &sat, !drained && bytes >= BURST); // saturated: bulk data, not a trickle of ACKs
        j->nruns = 0;
        for (int pi = 0; pi < c->npeers && n; pi++) { // one run per peer, each with its keypair
            size_t off = m;
            for (size_t i = 0; i < n; i++)
                if (j->peer[i] == pi) j->bufs[m++] = (axis_buf){j->mem[i], j->lens[i], BUFSZ};
            if (m == off) continue;
            run_t *u = &j->run[j->nruns];
            u->kp = peer_tx(c, pi, &u->to);
            if (!u->kp) { ADD(c->tx_nokey, m - off); m = off; continue; }
            u->off = off, u->n = m - off;
            j->nruns++;
        }
        if (j->nruns) pring_submit_auto(r, &j->h, &g_pool, &g_load); // else the job stays free
    }
    return NULL;
}

static void rx_process(pjob *h) {
    rxjob *j = (rxjob *)h;
    for (size_t k = 0; k < j->nruns; k++) {
        run_t *u = &j->run[k];
        axis_open_batch_on(u->kp, aead_for(1, u->kp), j->bufs + u->off, u->n, j->st + u->off);
    }
}

static void rx_deliver(pjob *h) {
    rxjob *j = (rxjob *)h;
    tun_ctx *c = j->c;
    for (size_t k = 0; k < j->nruns; k++) { // allowed IPs, key confirmation, roaming, liveness
        run_t *u = &j->run[k];
        source_check(c, u->dp, j->bufs + u->off, j->st + u->off, u->n);
        size_t last = SIZE_MAX;
        int data = 0;
        for (size_t i = u->off; i < u->off + u->n; i++)
            if (j->st[i] == AXIS_OK) last = i, data |= j->bufs[i].len > 0;
        if (last != SIZE_MAX) {
            axis_endpoint e;
            ep_of(&e, &j->from[j->src[last]]);
            int lane0 = j->bufs[last].data[15] == 0; // lanes >= 1 come from ephemeral ports (spec 8.5)
            pthread_mutex_lock(&c->smu);
            axis_device_rx_ok(&c->dev, u->dp, u->kp, lane0 ? &e : NULL, now_ns(), data);
            pthread_mutex_unlock(&c->smu);
        }
        axis_keypair_put(u->kp);
    }
    size_t bad = 0, total = 0;
    for (size_t i = 0; i < j->n; i++) {
        if (j->st[i] != AXIS_OK) bad += j->st[i] != ST_CONTROL && j->st[i] != ST_SPOOF;
        else if (j->bufs[i].len) j->q[i] = (uint8_t)(c->L > 1 ? inner_q(j->bufs[i].data + AXIS_HDR_LEN, j->bufs[i].len, c->L) : 0), total++;
    }
    ADD(c->rx_pk, total), ADD(c->rx_bad, bad);
    for (int q = 0; q < c->L && total; q++) { // one ordered write batch per TUN queue
        size_t m = 0;
        for (size_t i = 0; i < j->n; i++)
            if (j->st[i] == AXIS_OK && j->bufs[i].len && j->q[i] == q) j->pk[m] = j->bufs[i].data + AXIS_HDR_LEN, j->pl[m++] = j->bufs[i].len;
        if (m) tun_write(c, c->tfq[q], j, m);
    }
    atomic_store_explicit(&h->state, PJ_FREE, memory_order_release);
}

static void *rx_source(void *arg) {
    tun_ctx *c = ((void **)arg)[0];
    int r = (int)(intptr_t)((void **)arg)[1], sat = 0, coalescing = c->gro;
    char nm[16];
    snprintf(nm, sizeof nm, "rx%d", r);
    pipe_setname(nm);
    pring *ring = &g_rxr[r].r;
    while (!g_stop) {
        if (r == 0) ticks(c);
        if (!wait_in(c->rs[r])) { pload_mark(&g_load, &sat, 0); continue; }
        rxjob *j = (rxjob *)pring_acquire(ring);
        int want = coalescing ? RXJGRO : RXJMSG, got = udp_recv(c, c->rs[r], j, &coalescing);
        size_t bytes = 0, n = 0;
        for (int i = 0; i < got; i++) bytes += j->mlen[i];
        pload_mark(&g_load, &sat, got == want && bytes >= BURST);
        if (got <= 0) continue;
        ADD(c->rx_msg, (uint64_t)got), ADD(c->rx_by, bytes);
        for (int i = 0; i < got; i++) // datagrams -> packets (a GRO burst holds several)
            for (uint32_t off = 0; off < j->mlen[i] && n < RXJPKT; off += j->mseg[i]) {
                uint32_t l = j->mlen[i] - off < j->mseg[i] ? j->mlen[i] - off : j->mseg[i];
                j->bufs[n] = (axis_buf){j->mbase[i] + off, l, l};
                j->src[n++] = (uint8_t)i;
            }
        // control messages now; data in runs of one receiver index, each with its keypair
        uint64_t now = now_ns();
        j->n = n, j->nruns = 0;
        for (size_t i = 0; i < n;) {
            int t = axis_msg_type(j->bufs[i].data, j->bufs[i].len);
            uint32_t idx, x;
            if (t != AXIS_MSG_DATA || axis_peek_index(j->bufs[i].data, j->bufs[i].len, &idx)) {
                j->st[i] = AXIS_EFORMAT;
                if (t == AXIS_MSG_HELLO || t == AXIS_MSG_RESP || t == AXIS_MSG_CONF || t == AXIS_MSG_COOKIE)
                    control_in(c, j->bufs[i].data, j->bufs[i].len, &j->from[j->src[i]], now), j->st[i] = ST_CONTROL;
                i++;
                continue;
            }
            size_t e = i + 1;
            while (e < n && axis_msg_type(j->bufs[e].data, j->bufs[e].len) == AXIS_MSG_DATA && !axis_peek_index(j->bufs[e].data, j->bufs[e].len, &x) && x == idx) e++;
            axis_dpeer *dp = NULL;
            pthread_mutex_lock(&c->smu);
            axis_keypair *kp = axis_device_rx(&c->dev, idx, now, &dp);
            pthread_mutex_unlock(&c->smu);
            if (kp && j->nruns < sizeof j->run / sizeof j->run[0]) {
                j->run[j->nruns++] = (run_t){.kp = kp, .dp = dp, .off = i, .n = e - i};
            } else {
                if (kp) axis_keypair_put(kp);
                for (size_t k = i; k < e; k++) j->st[k] = AXIS_EINDEX;
            }
            i = e;
        }
        pring_submit_auto(ring, &j->h, &g_pool, &g_load);
    }
    return NULL;
}

// ---------------------------------------------------------------------------------------
// setup
// ---------------------------------------------------------------------------------------
// HOST:PORT or [V6]:PORT -> sockaddr_in6 (IPv4 as a mapped address)
static int resolve(const char *hostport, struct sockaddr_in6 *out) {
    char host[128];
    snprintf(host, sizeof host, "%s", hostport);
    char *colon = strrchr(host, ':'), *h = host;
    if (!colon) return -1;
    *colon = 0;
    if (*h == '[') {
        char *e = strchr(++h, ']');
        if (!e) return -1;
        *e = 0;
    }
    struct addrinfo hints = {.ai_family = AF_INET6, .ai_socktype = SOCK_DGRAM, .ai_flags = AI_V4MAPPED | AI_ALL}, *res;
    if (getaddrinfo(h, colon + 1, &hints, &res)) return -1;
    memcpy(out, res->ai_addr, sizeof *out);
    freeaddrinfo(res);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "genkey")) return genkey(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "pubkey")) return pubkey(argv[2]);
    static tun_ctx c;
    const char *keyf = NULL, *addr = NULL, *paddr = NULL, *pskf = NULL, *peers[16];
    int lport = 0, opt, np = 0, lanes = 0, pool = -1, keepalive = 0;
    while ((opt = getopt(argc, argv, "k:K:s:l:a:P:Lj:c:A:")) != -1) {
        if (opt == 'k') keyf = optarg;
        else if (opt == 'K' && np < 16) peers[np++] = optarg;
        else if (opt == 's') pskf = optarg;
        else if (opt == 'l') lport = atoi(optarg);
        else if (opt == 'a') addr = optarg;
        else if (opt == 'P') paddr = optarg;
        else if (opt == 'L') c.force_load = 1;
        else if (opt == 'j') lanes = atoi(optarg);
        else if (opt == 'c') pool = atoi(optarg);
        else if (opt == 'A') keepalive = atoi(optarg);
    }
    if (!keyf || !np || !addr || !paddr) {
        fprintf(stderr, "usage: axis-tun genkey FILE | pubkey FILE |\n"
                        "       -k KEYFILE -K PUB[@HOST:PORT][=PREFIX[,PREFIX...]] [-K ...] [-s PSKFILE] [-l PORT] [-L]\n"
                        "       [-j LANES] [-c WORKERS] [-A SECONDS] -a LOCAL_IP -P PEER_IP\n");
        return 2;
    }
    pthread_mutex_init(&c.smu, NULL);
    uint8_t priv[32], psk[32];
    load_hex(keyf, priv, 32);
    if (pskf) load_hex(pskf, psk, 32);
    if (axis_device_init(&c.dev, priv, (size_t)np)) { fprintf(stderr, "bad private key\n"); return 1; }
    axis_wipe(priv, 32);
    for (int i = 0; i < np; i++) { // PUB[@HOST:PORT][=PREFIX,...]
        char spec[256], all[] = "0.0.0.0/0,::/0";
        snprintf(spec, sizeof spec, "%s", peers[i]);
        char *eq = strchr(spec, '='), *at = strchr(spec, '@');
        if (eq) *eq++ = 0;
        if (at) *at++ = 0;
        uint8_t pub[32];
        struct sockaddr_in6 sa;
        axis_endpoint e;
        if (strlen(spec) != 64 || parse_hex(spec, pub, 32)) { fprintf(stderr, "peer %d: public key must be 64 hex chars\n", i); return 2; }
        if (at && resolve(at, &sa)) { fprintf(stderr, "peer %d: cannot resolve %s\n", i, at); return 2; }
        if (at) ep_of(&e, &sa);
        axis_dpeer *dp = axis_device_add_peer(&c.dev, pub, pskf ? psk : NULL, at ? &e : NULL);
        if (!dp) { fprintf(stderr, "peer %d: rejected (bad or duplicate key)\n", i); return 1; }
        dp->keepalive_ns = (uint64_t)keepalive * 1000000000ULL;
        if (!eq && np == 1) eq = all; // the only peer: everything
        for (char *tok = eq ? strtok(eq, ",") : NULL; tok; tok = strtok(NULL, ","))
            if (axis_aip_add(&c.aip, tok, dp)) { fprintf(stderr, "peer %d: bad allowed prefix %s\n", i, tok); return 2; }
        if (!eq) fprintf(stderr, "axis-tun: peer %d has no allowed IPs (nothing routed to or accepted from it)\n", i);
    }
    c.npeers = np;
    axis_wipe(psk, 32);

    // the one derived quantity: how many lanes this machine can drive at full rate
    long hw = sysconf(_SC_NPROCESSORS_ONLN), u = hw / THREADS_PER_LANE;
    c.L = lanes > 0 ? lanes : (int)u;
    c.L = c.L < 1 ? 1 : c.L > TUN_QUEUES ? TUN_QUEUES : c.L;
    c.C = pool >= 0 ? pool : u >= 2 ? (int)u : 0; // a hand-off needs >= 2 workers per saturated source (D007)
    if (c.C > 64) c.C = 64;
    c.load_limit = handshake_capacity() / 2;
    int port = udp_open(&c, lport);
    char ifn[64] = {0};
    tun_open(&c, ifn, sizeof ifn);
    configure(ifn, addr, paddr);
    fprintf(stderr, "axis-tun: %s, %d peer(s), aead %s, udp :%d, %d lane(s), %d crypto worker(s), tun offload %s, udp gro %s, "
                    "under load above %llu handshake msgs/s%s\n",
            ifn, np, axis_aead_impl(), port, c.L, c.C, c.offload == 2 ? "tso" : "off", c.gro ? "on" : "off",
            (unsigned long long)c.load_limit, c.force_load ? " (forced)" : "");
    for (int i = 0; i < np; i++) { // handshake at start with every peer we can reach
        struct sockaddr_in6 to;
        axis_keypair *kp = peer_tx(&c, i, &to);
        if (kp) axis_keypair_put(kp);
    }
    struct sigaction sa = {.sa_handler = on_sig};
    sigaction(SIGINT, &sa, NULL), sigaction(SIGTERM, &sa, NULL);

    ppool_start(&g_pool, c.C, &g_pool_stop);
    static void *args[2 * MAXL][2];
    pthread_t th[2 * MAXL];
    int nth = 0;
    for (int l = 0; l < c.L; l++) {
        for (int k = 0; k < RJ; k++) {
            txjob *t = calloc(1, sizeof *t);
            rxjob *x = calloc(1, sizeof *x);
            if (!t || !x) die("calloc");
            t->c = x->c = &c, t->lane = x->r = l;
            g_txr[l].slot[k] = &t->h, g_rxr[l].slot[k] = &x->h;
        }
        pring_init(&g_txr[l].r, RJ, g_txr[l].slot), g_txr[l].r.process = tx_process, g_txr[l].r.deliver = tx_deliver;
        pring_init(&g_rxr[l].r, RJ, g_rxr[l].slot), g_rxr[l].r.process = rx_process, g_rxr[l].r.deliver = rx_deliver;
        args[l][0] = args[MAXL + l][0] = &c;
        args[l][1] = args[MAXL + l][1] = (void *)(intptr_t)l;
        if (pthread_create(&th[nth++], NULL, tx_source, args[l]) || pthread_create(&th[nth++], NULL, rx_source, args[MAXL + l])) die("pthread_create");
    }
    for (int i = 0; i < nth; i++) pthread_join(th[i], NULL);
    g_pool_stop = 1;
    for (int i = 0; i < g_pool.n; i++) pthread_join(g_pool.th[i], NULL);

    fprintf(stderr, "axis-tun: tx %llu pkts %llu B (dropped %llu, no key %llu, tun reads %llu), rx %llu pkts %llu B (rejected %llu, udp msgs %llu, tun writes %llu)\n",
            (unsigned long long)c.tx_pk, (unsigned long long)c.tx_by, (unsigned long long)c.tx_drop, (unsigned long long)c.tx_nokey,
            (unsigned long long)c.tx_rd, (unsigned long long)c.rx_pk, (unsigned long long)c.rx_by, (unsigned long long)c.rx_bad,
            (unsigned long long)c.rx_msg, (unsigned long long)c.rx_wr);
    uint64_t keys = 0;
    for (int i = 0; i < np; i++) keys += c.dev.peers[i].handshakes;
    fprintf(stderr, "axis-tun: handshake msgs ok %llu, rejected %llu, initiations sent %llu, keys installed %llu, cookies sent %llu / received %llu, no route %llu, spoofed source %llu\n",
            (unsigned long long)c.hs_ok, (unsigned long long)c.hs_bad, (unsigned long long)c.hs_sent, (unsigned long long)keys,
            (unsigned long long)c.ck_sent, (unsigned long long)c.ck_rx, (unsigned long long)c.tx_noroute, (unsigned long long)c.rx_spoof);
    axis_aip_free(&c.aip);
    axis_device_free(&c.dev);
    return 0;
}
