// pipe.h: threading primitives for the AXIS data-plane pipeline (E012, D007). Portable C11 +
// pthreads: the same pipeline on every platform (PRINCIPLES 9).
//
//   pq     bounded MPMC queue (Vyukov) with spin-then-sleep waiting; producers wake only
//          when a consumer is actually asleep, so a busy pipeline makes no wake syscalls.
//   pring  per-source ordered ring of jobs. The source submits jobs in order; any thread
//          may finish them in any order; delivery runs in submission order, serially per
//          ring, on whichever thread finishes the job at the head ("drain").
//   ppool  C worker threads that pop jobs, run ring->process, then finish them.
// With no pool (C = 0) the source runs process + finish inline: the lane model on the
// same code path, so inline and pooled runs differ only by the handoff.
#pragma once
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>

#if defined(__APPLE__)
#define pipe_setname(n) pthread_setname_np(n)
#else
#define pipe_setname(n) pthread_setname_np(pthread_self(), n)
#endif

static inline void cpu_relax(void) {
#if defined(__x86_64__)
    __builtin_ia32_pause();
#elif defined(__aarch64__)
    __asm__ volatile("yield");
#endif
}

// ---------------- MPMC queue ----------------
typedef struct {
    _Atomic size_t seq;
    void *v;
} pq_cell;

typedef struct {
    pq_cell *c;
    size_t mask;
    _Alignas(64) _Atomic size_t head; // next enqueue position
    _Alignas(64) _Atomic size_t tail; // next dequeue position
    _Alignas(64) _Atomic int sleepers;
    pthread_mutex_t mu; // sleeping only: a busy queue never touches it
    pthread_cond_t cv;
    _Atomic uint64_t wakes; // stats: wake syscalls issued
} pq;

static inline void pq_init(pq *q, size_t n) { // n: power of two
    q->c = calloc(n, sizeof *q->c);
    q->mask = n - 1;
    for (size_t i = 0; i < n; i++) atomic_init(&q->c[i].seq, i);
    atomic_init(&q->head, 0), atomic_init(&q->tail, 0), atomic_init(&q->sleepers, 0);
    pthread_mutex_init(&q->mu, NULL), pthread_cond_init(&q->cv, NULL);
}

static inline int pq_push(pq *q, void *v) {
    size_t pos = atomic_load_explicit(&q->head, memory_order_relaxed);
    pq_cell *c;
    for (;;) {
        c = &q->c[pos & q->mask];
        size_t seq = atomic_load_explicit(&c->seq, memory_order_acquire);
        intptr_t d = (intptr_t)seq - (intptr_t)pos;
        if (d == 0) {
            if (atomic_compare_exchange_weak_explicit(&q->head, &pos, pos + 1, memory_order_relaxed, memory_order_relaxed)) break;
        } else if (d < 0) {
            return 0; // full
        } else {
            pos = atomic_load_explicit(&q->head, memory_order_relaxed);
        }
    }
    c->v = v;
    atomic_store_explicit(&c->seq, pos + 1, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst); // the push is visible before we look for sleepers
    if (atomic_load(&q->sleepers)) {             // pairs with the sleeper's increment-then-pop
        pthread_mutex_lock(&q->mu);
        pthread_cond_signal(&q->cv);
        pthread_mutex_unlock(&q->mu);
        atomic_fetch_add_explicit(&q->wakes, 1, memory_order_relaxed);
    }
    return 1;
}

static inline void *pq_pop(pq *q) {
    size_t pos = atomic_load_explicit(&q->tail, memory_order_relaxed);
    pq_cell *c;
    for (;;) {
        c = &q->c[pos & q->mask];
        size_t seq = atomic_load_explicit(&c->seq, memory_order_acquire);
        intptr_t d = (intptr_t)seq - (intptr_t)(pos + 1);
        if (d == 0) {
            if (atomic_compare_exchange_weak_explicit(&q->tail, &pos, pos + 1, memory_order_relaxed, memory_order_relaxed)) break;
        } else if (d < 0) {
            return NULL; // empty
        } else {
            pos = atomic_load_explicit(&q->tail, memory_order_relaxed);
        }
    }
    void *v = c->v;
    atomic_store_explicit(&c->seq, pos + q->mask + 1, memory_order_release);
    return v;
}

static inline uint64_t pipe_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

// spin for spin_ns, then sleep until a push (or 100 ms, to re-check *stop)
static inline void *pq_pop_wait(pq *q, volatile int *stop, uint64_t spin_ns) {
    for (;;) {
        uint64_t end = pipe_ns() + spin_ns;
        for (int i = 0;; i++) {
            void *v = pq_pop(q);
            if (v) return v;
            cpu_relax();
            if ((i & 63) == 63 && pipe_ns() > end) break;
        }
        if (*stop) return NULL;
        pthread_mutex_lock(&q->mu);
        atomic_fetch_add(&q->sleepers, 1);
        void *v = pq_pop(q);
        if (!v) {
            struct timespec t;
            clock_gettime(CLOCK_REALTIME, &t);
            t.tv_nsec += 100000000; // re-check *stop every 100 ms
            if (t.tv_nsec >= 1000000000) t.tv_sec++, t.tv_nsec -= 1000000000;
            pthread_cond_timedwait(&q->cv, &q->mu, &t);
        }
        atomic_fetch_sub(&q->sleepers, 1);
        pthread_mutex_unlock(&q->mu);
        if (v) return v;
    }
}

// ---------------- ordered ring ----------------
enum { PJ_FREE = 0, PJ_PENDING = 1, PJ_DONE = 2, PJ_HELD = 3 };

struct pring;
typedef struct pjob {
    _Atomic int state;
    _Atomic int refs; // deliver may hand pieces to other threads; FREE when refs drop to 0
    struct pring *ring;
} pjob;

typedef struct pring {
    pjob **slot;
    size_t mask;
    size_t tail; // source thread only
    _Alignas(64) _Atomic size_t head;
    _Atomic int draining;
    void (*process)(pjob *); // parallel stage (crypto)
    void (*deliver)(pjob *); // ordered stage; must leave the job FREE or HELD
    void *user;
    uint64_t stall; // stats: times the source waited for a free slot
} pring;

static inline void pjob_release(pjob *j) { // drop one reference taken by deliver
    if (atomic_fetch_sub_explicit(&j->refs, 1, memory_order_acq_rel) == 1) atomic_store_explicit(&j->state, PJ_FREE, memory_order_release);
}

static inline void pring_drain(pring *r) {
    for (;;) {
        int z = 0;
        if (!atomic_compare_exchange_strong(&r->draining, &z, 1)) return; // someone else delivers
        for (;;) {
            size_t h = atomic_load_explicit(&r->head, memory_order_relaxed);
            pjob *j = r->slot[h & r->mask];
            if (atomic_load_explicit(&j->state, memory_order_acquire) != PJ_DONE) break;
            r->deliver(j);
            atomic_store_explicit(&r->head, h + 1, memory_order_relaxed);
        }
        atomic_store(&r->draining, 0);
        size_t h = atomic_load_explicit(&r->head, memory_order_relaxed);
        if (atomic_load_explicit(&r->slot[h & r->mask]->state, memory_order_acquire) != PJ_DONE) return;
    }
}

static inline void pjob_finish(pjob *j) {
    atomic_store_explicit(&j->state, PJ_DONE, memory_order_release);
    pring_drain(j->ring);
}

// source side: next free job in order (waits while the ring is full)
static inline pjob *pring_acquire(pring *r) {
    pjob *j = r->slot[r->tail & r->mask];
    if (atomic_load_explicit(&j->state, memory_order_acquire) != PJ_FREE) {
        r->stall++;
        for (int i = 0; atomic_load_explicit(&j->state, memory_order_acquire) != PJ_FREE; i++) {
            pring_drain(r);
            if (i > 64) sched_yield(); else cpu_relax();
        }
    }
    return j;
}

static inline void pring_init(pring *r, size_t n, pjob **jobs) { // n: power of two; jobs[i] preallocated
    r->slot = jobs;
    r->mask = n - 1;
    r->tail = 0;
    atomic_init(&r->head, 0), atomic_init(&r->draining, 0);
    for (size_t i = 0; i < n; i++) atomic_init(&jobs[i]->state, PJ_FREE), jobs[i]->ring = r;
}

// ---------------- worker pool ----------------
typedef struct {
    pq q;
    int n;
    volatile int *stop;
    uint64_t spin_ns; // spin before sleeping (E012: short spins = wake storms, -25..30%)
    _Atomic int idle; // workers waiting for a job (D007: hand off only when one is free)
    pthread_t th[64];
} ppool;

static void *ppool_worker(void *arg) {
    ppool *p = arg;
    pipe_setname("cw");
    while (!*p->stop) {
        atomic_fetch_add_explicit(&p->idle, 1, memory_order_relaxed);
        pjob *j = pq_pop_wait(&p->q, p->stop, p->spin_ns);
        atomic_fetch_sub_explicit(&p->idle, 1, memory_order_relaxed);
        if (!j) continue;
        j->ring->process(j);
        pjob_finish(j);
    }
    return NULL;
}

static inline void ppool_start(ppool *p, int n, volatile int *stop) {
    pq_init(&p->q, 4096);
    p->n = n, p->stop = stop;
    if (!p->spin_ns) p->spin_ns = 200000; // 200 us
    for (int i = 0; i < n; i++) pthread_create(&p->th[i], NULL, ppool_worker, p);
}

// source side: hand a filled job to the pool (or run it inline when pool is NULL)
static inline void pring_submit(pring *r, pjob *j, ppool *pool) {
    atomic_store_explicit(&j->state, PJ_PENDING, memory_order_relaxed);
    r->tail++;
    if (!pool) {
        r->process(j);
        pjob_finish(j);
        return;
    }
    while (!pq_push(&pool->q, j)) { // pool queue full: help out
        pjob *o = pq_pop(&pool->q);
        if (o) o->ring->process(o), pjob_finish(o);
    }
}

// D007 adaptive hand-off. A source is "saturated" while each read fills a whole job (it never
// drains its queue) with bulk data (the caller decides; ACK streams fill jobs with tiny packets). Hand the job to the pool only while a worker is free and at most C/2
// sources are saturated, i.e. each saturated source can get two or more workers: one busy
// source (a single flow) becomes a pipeline; many busy sources (many flows) run inline as
// lanes, with no hand-off cost and no workers competing with them for cores.
typedef struct { _Atomic int saturated; } pload;
static inline void pload_mark(pload *g, int *mine, int full) {
    if (full != *mine) atomic_fetch_add_explicit(&g->saturated, full ? 1 : -1, memory_order_relaxed), *mine = full;
}
static inline void pring_submit_auto(pring *r, pjob *j, ppool *pool, pload *g) {
    int use = pool && pool->n && atomic_load_explicit(&pool->idle, memory_order_relaxed) > 0 &&
              2 * atomic_load_explicit(&g->saturated, memory_order_relaxed) <= pool->n;
    pring_submit(r, j, use ? pool : NULL);
}
