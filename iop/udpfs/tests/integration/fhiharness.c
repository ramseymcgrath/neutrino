/*
 * Task 11 gate harness: the IOP's fhi read path (src/v2/rapath.c + ra.c,
 * the code udpfs_fhi.c runs) over the host glue (hostconn) against the Go
 * v2 server, optionally through linkproxy. The IOP-only parts are
 * replaced 1:1: semaphore -> mutex, prefetch thread (prio 7) -> pthread,
 * udprdma_wait_recv -> hc_wait_timeout, udpfs_core_bwrite -> BWRITE calls.
 *
 *   fhiharness [opts] seq PATH OUT     cdvdman-like sequential reads, data to OUT
 *   fhiharness [opts] random PATH REF  mixed reads + writes vs local reference copy REF
 * opts: --disc IP:PORT --hint P --ra KIB (0 = ring off) --slot KIB --pf N
 *       --rlim S --rsize SECTORS512 (default 32 = 16 KiB) --ops N --seed N
 *       --hook-at BYTES --hook-cmd CMD (seq: run CMD once after BYTES)
 *
 * Checks: data (seq: by the caller's sha256 of OUT; random: every read vs
 * REF), and "no fill_done before release": every payload copy into ring
 * memory must land in a slot whose fill is armed (posted, not yet
 * completed); a copy into a disarmed slot is a violation.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "hostconn.h"
#include "rapath.h"

#define MSG_OPEN_REQ     0x10
#define MSG_OPEN_REPLY   0x11
#define MSG_CLOSE_REQ    0x12
#define MSG_BWRITE_REQ   0x2A
#define MSG_WRITE_DONE   0x18
#define F_RDONLY 0x01
#define F_RDWR   0x03

static hostconn_t H;
static rp_t RP;
static pthread_mutex_t elock = PTHREAD_MUTEX_INITIALIZER; /* engine lock (IOP: semaphore) */
static pthread_mutex_t kmu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t kcv = PTHREAD_COND_INITIALIZER;
static int kicked;
static volatile int stop_worker;

/* fill_mark bookkeeping, own lock (taken from the RX path too) */
static pthread_mutex_t amu = PTHREAD_MUTEX_INITIALIZER;
static uint8_t *ring;
static uint32_t ring_bytes, slot_bytes = 64 * 1024;
static uint8_t armed[RA_MAX_SLOTS];
static uint64_t ring_copies, violations, arm_errors;

static uint32_t opt_ra_kib = 768, opt_pf = 0, opt_rlim = 600, opt_rsize = 32, opt_ops = 20000, opt_seed = 1;
static uint64_t opt_hook_at = ~0ull;
static const char *opt_hook_cmd;

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec / 1e9;
}

static void put32(uint8_t *p, uint32_t v)
{
    memcpy(p, &v, 4);
}
static uint32_t get32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

/* ---- rp_ops_t over hostconn ---- */

static int o_post(void *ctx, void *buf, uint32_t cap, void *rhdr, uint32_t rhcap, uint32_t *id)
{
    (void)ctx;
    return conn_post(&H.c, buf, cap, rhdr, rhcap, id) < 0 ? -1 : 0;
}

static int o_send(void *ctx, uint32_t id, const void *hdr, uint32_t hlen)
{
    (void)ctx;
    return conn_send(&H.c, id, hdr, hlen, NULL, 0, 0) < 0 ? -1 : 0;
}

static int o_wait(void *ctx, uint32_t id, uint32_t timeout_ms, uint32_t *rhl)
{
    int r = hc_wait_timeout(&H, id, timeout_ms, rhl);
    (void)ctx;
    if (r == CONN_EAGAIN)
        return RP_ETIMEDOUT;
    if (r == CONN_EINVAL)
        return RP_EGONE;
    return r;
}

static int o_cancel(void *ctx, uint32_t id)
{
    (void)ctx;
    return hc_cancel(&H, id);
}

/* udpfs_core_bwrite: <= 64 KiB BWRITE messages, mutating (R13), no limit. */
static int o_bwrite(void *ctx, int32_t handle, uint32_t sector, const void *buf, uint32_t count)
{
    uint32_t done = 0;
    (void)ctx;
    while (done < count) {
        uint8_t hdr[16] = {0}, rh[60];
        uint32_t n = count - done < 128 ? count - done : 128, rhl = 0;
        int r;
        hdr[0] = MSG_BWRITE_REQ;
        hdr[2] = (uint8_t)n;
        hdr[3] = (uint8_t)(n >> 8);
        put32(hdr + 4, (uint32_t)handle);
        put32(hdr + 8, sector + done);
        r = hc_call(&H, hdr, 16, (const uint8_t *)buf + done * 512u, n * 512u, NULL, 0, rh, sizeof(rh), 1, &rhl);
        if (r < 0 || rhl < 8 || rh[0] != MSG_WRITE_DONE || (int32_t)get32(rh + 4) < 0)
            return r < 0 ? r : -1;
        done += n;
    }
    return (int)done;
}

static void o_lock(void *ctx)
{
    (void)ctx;
    pthread_mutex_lock(&elock);
}
static void o_unlock(void *ctx)
{
    (void)ctx;
    pthread_mutex_unlock(&elock);
}
static void o_kick(void *ctx)
{
    (void)ctx;
    pthread_mutex_lock(&kmu);
    kicked = 1;
    pthread_cond_signal(&kcv);
    pthread_mutex_unlock(&kmu);
}
static void o_idle(void *ctx)
{
    struct timespec dl;
    (void)ctx;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_nsec += 100 * 1000000L;
    if (dl.tv_nsec >= 1000000000L) {
        dl.tv_sec++;
        dl.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&kmu);
    if (!kicked)
        pthread_cond_timedwait(&kcv, &kmu, &dl);
    kicked = 0;
    pthread_mutex_unlock(&kmu);
}
static uint32_t o_now(void *ctx)
{
    (void)ctx;
    return (uint32_t)(now_s() * 1000.0);
}

static void o_mark(void *ctx, const void *buf, uint32_t len, int arm)
{
    uint32_t slot = (uint32_t)((const uint8_t *)buf - ring) / slot_bytes;
    (void)ctx;
    (void)len;
    pthread_mutex_lock(&amu);
    if (slot >= RA_MAX_SLOTS || armed[slot] == (uint8_t)arm)
        arm_errors++;
    else
        armed[slot] = (uint8_t)arm;
    pthread_mutex_unlock(&amu);
}

/* RX path: a payload copy into ring memory must target an armed slot. */
static void copy_hook(void *arg, const void *dst, uint32_t len)
{
    const uint8_t *d = dst;
    (void)arg;
    if (ring == NULL || d < ring || d >= ring + ring_bytes)
        return;
    pthread_mutex_lock(&amu);
    ring_copies++;
    {
        uint32_t s0 = (uint32_t)(d - ring) / slot_bytes, s1 = (uint32_t)(d + len - 1 - ring) / slot_bytes;
        if (s0 != s1 || !armed[s0])
            violations++;
    }
    pthread_mutex_unlock(&amu);
}

static void *worker(void *arg)
{
    (void)arg;
    while (!stop_worker)
        rp_worker_step(&RP, 1000);
    return NULL;
}

/* ---- UDPFS helpers ---- */

static int32_t do_open(const char *path, uint16_t flags, uint64_t *size)
{
    uint8_t hdr[8] = {0}, data[264] = {0}, rh[60];
    uint32_t pl = (uint32_t)strlen(path) + 1, rhl = 0;
    int r;
    hdr[0] = MSG_OPEN_REQ;
    hdr[2] = (uint8_t)flags;
    hdr[3] = (uint8_t)(flags >> 8);
    memcpy(data, path, pl);
    r = hc_call(&H, hdr, 8, data, (pl + 3) & ~3u, NULL, 0, rh, sizeof(rh), 1, &rhl);
    if (r < 0)
        return r;
    if (rhl < 20 || rh[0] != MSG_OPEN_REPLY)
        return -1000;
    if (size)
        *size = get32(rh + 12) | ((uint64_t)get32(rh + 16) << 32);
    return (int32_t)get32(rh + 4);
}

static void do_close(int32_t h)
{
    uint8_t hdr[8] = {0}, rh[60];
    uint32_t rhl = 0;
    hdr[0] = MSG_CLOSE_REQ;
    put32(hdr + 4, (uint32_t)h);
    hc_call(&H, hdr, 8, NULL, 0, NULL, 0, rh, sizeof(rh), 1, &rhl);
}

static void print_stats(const char *tag, double secs)
{
    rp_stats_t *s = &RP.st;
    conn_stats_t c;
    uint32_t served = s->hits + s->pending_hits;
    conn_get_stats(&H.c, &c);
    printf("%s: ring %u KiB (%u slots x %u KiB, pf_max %u) reads %u ring_reads %u hits %u pending_hits %u "
           "pending_waits %u direct %u taken_by_demand %u\n",
           tag, RP.ra.nslots * RP.ra.slot_bytes / 1024, RP.ra.nslots, RP.ra.slot_bytes / 1024, RP.pf_max, s->reads,
           s->ring_reads, s->hits, s->pending_hits, s->pending_waits, s->direct, s->taken_by_demand);
    printf("%s: hit ratio %.4f (immediate %.4f) pf issued %u ok %u short %u fail %u nobuf %u; ra evictions %u stale %u "
           "aborts %u; errors %u rlim_fail %u writes %u max_read_ms %u\n",
           tag, s->ring_reads ? (double)served / s->ring_reads : 0.0,
           s->ring_reads ? (double)s->hits / s->ring_reads : 0.0, s->pf_issued, s->pf_ok, s->pf_short, s->pf_fail,
           s->pf_nobuf,
           RP.ra.st.evictions, RP.ra.st.stale_drop, RP.ra.st.aborts, s->errors, s->rlim_fail, s->writes,
           s->max_wait_ms);
    printf("%s: transport srtt_ms %.1f retx %u timeouts %u stalls %u resumes %u reissued %u sessions_lost %u "
           "payload %u\n",
           tag, c.srtt_us / 1000.0, c.retx, c.timeouts, c.stalls, c.resumes, c.reissued, c.sessions_lost, c.payload);
    printf("%s: fill check: %llu ring copies, %llu violations, %llu arm errors (%.1f s)\n", tag,
           (unsigned long long)ring_copies, (unsigned long long)violations, (unsigned long long)arm_errors, secs);
}

/* cdvdman: sequential opt_rsize-sector demand reads of the whole file. */
static int cmd_seq(const char *path, const char *out)
{
    uint64_t size = 0, off = 0;
    int32_t h = do_open(path, F_RDONLY, &size);
    uint8_t *buf;
    double t0, secs;
    int hooked = 0, rc = 0;
    FILE *f;
    if (h < 0) {
        fprintf(stderr, "open %s: %d\n", path, h);
        return 1;
    }
    rp_invalidate_file(&RP, h); /* open */
    buf = malloc(size);
    t0 = now_s();
    while (off < size) {
        uint32_t sec = (uint32_t)(off / 512), n = opt_rsize;
        int r;
        if ((uint64_t)n * 512 > size - off)
            n = (uint32_t)((size - off + 511) / 512);
        r = rp_read(&RP, h, sec, buf + off, n);
        if (r != (int)n) {
            fprintf(stderr, "seq: read at %llu (%u sectors): %d after %.2f s\n", (unsigned long long)off, n, r,
                    now_s() - t0);
            rc = 1;
            break;
        }
        off += (uint64_t)n * 512;
        if (!hooked && opt_hook_cmd && off >= opt_hook_at) {
            hooked = 1;
            printf("hook at %llu bytes (%.2f s): %s\n", (unsigned long long)off, now_s() - t0, opt_hook_cmd);
            fflush(stdout);
            if (system(opt_hook_cmd) != 0)
                fprintf(stderr, "hook command failed\n");
        }
    }
    secs = now_s() - t0;
    if (!rc)
        printf("seq: %llu bytes in %.3f s = %.3f MB/s goodput (%.3f MiB/s), %u-sector reads\n",
               (unsigned long long)size, secs, size / secs / 1e6, size / secs / 1048576.0, opt_rsize);
    rp_invalidate_file(&RP, h); /* close */
    do_close(h);
    print_stats("seq", secs);
    f = fopen(out, "wb");
    if (!f || fwrite(buf, 1, size, f) != size) {
        fprintf(stderr, "write %s failed\n", out);
        return 1;
    }
    fclose(f);
    free(buf);
    return rc || violations || arm_errors;
}

static uint32_t rng;
static uint32_t rnd(void)
{
    rng ^= rng << 13;
    rng ^= rng >> 17;
    rng ^= rng << 5;
    return rng;
}

/* Mixed workload vs a local reference copy of the served file. */
static int cmd_random(const char *path, const char *refpath)
{
    uint64_t size = 0;
    int32_t h = do_open(path, F_RDWR, &size);
    uint8_t *ref, *buf, *wbuf;
    FILE *f;
    uint32_t nsec, op, bad = 0, nread = 0, nwrite = 0, stream[3];
    double t0;
    if (h < 0) {
        fprintf(stderr, "open %s: %d\n", path, h);
        return 1;
    }
    rp_invalidate_file(&RP, h);
    ref = malloc(size);
    buf = malloc(512 * 1024);
    wbuf = malloc(64 * 1024);
    f = fopen(refpath, "rb");
    if (!f || fread(ref, 1, size, f) != size) {
        fprintf(stderr, "reference %s\n", refpath);
        return 1;
    }
    fclose(f);
    nsec = (uint32_t)(size / 512);
    rng = opt_seed * 2654435761u + 1;
    for (op = 0; op < 3; op++)
        stream[op] = (rnd() % (nsec / 4)) & ~3u;
    t0 = now_s();
    for (op = 0; op < opt_ops; op++) {
        uint32_t r = rnd() % 100, sec, n;
        if (r < 8) {
            /* write (VMC-like: small, sometimes unaligned), often just ahead
             * of a stream where prefetches are in flight */
            n = 1 + rnd() % 64;
            sec = rnd() % (nsec - n);
            if (rnd() % 2) {
                uint32_t s = stream[rnd() % 3] + rnd() % 256;
                if (s + n < nsec)
                    sec = s;
            }
            for (uint32_t i = 0; i < n * 512; i++)
                wbuf[i] = (uint8_t)rnd();
            if (rp_write(&RP, h, sec, wbuf, n) != (int)n) {
                fprintf(stderr, "write at %u failed\n", sec);
                return 1;
            }
            memcpy(ref + (uint64_t)sec * 512, wbuf, n * 512);
            nwrite++;
            continue;
        }
        if (r < 70) {
            /* one of three sequential streams, cdvdman-sized */
            uint32_t s = rnd() % 3;
            n = opt_rsize;
            if (stream[s] + n > nsec)
                stream[s] = (rnd() % (nsec / 2)) & ~3u;
            sec = stream[s];
            stream[s] += n;
        } else if (r < 90) {
            /* random aligned */
            n = 4 * (1 + rnd() % 64);
            sec = (rnd() % (nsec - n)) & ~3u;
        } else {
            /* random unaligned */
            n = 1 + rnd() % 200;
            sec = rnd() % (nsec - n);
        }
        memset(buf, 0xEE, n * 512);
        if (rp_read(&RP, h, sec, buf, n) != (int)n) {
            fprintf(stderr, "read at %u n %u failed\n", sec, n);
            return 1;
        }
        nread++;
        if (memcmp(buf, ref + (uint64_t)sec * 512, n * 512) != 0) {
            if (bad < 10)
                fprintf(stderr, "STALE/BAD data: read sec %u n %u (op %u)\n", sec, n, op);
            bad++;
        }
    }
    /* final sweep: everything the server has equals the reference */
    for (uint64_t off = 0; off < size; off += 256 * 1024) {
        uint32_t n = size - off < 256 * 1024 ? (uint32_t)((size - off) / 512) : 512;
        if (rp_read(&RP, h, (uint32_t)(off / 512), buf, n) != (int)n || memcmp(buf, ref + off, n * 512) != 0) {
            fprintf(stderr, "sweep mismatch at %llu\n", (unsigned long long)off);
            bad++;
        }
    }
    printf("random: %u reads, %u writes, %u bad reads, %.1f s\n", nread, nwrite, bad, now_s() - t0);
    rp_invalidate_file(&RP, h);
    do_close(h);
    print_stats("random", now_s() - t0);
    free(ref);
    free(buf);
    free(wbuf);
    return bad || violations || arm_errors;
}

int main(int argc, char **argv)
{
    static const rp_ops_t ops = {NULL,   o_post, o_send, o_wait, o_cancel, o_bwrite, o_lock,
                                 o_unlock, o_kick, o_idle, o_now, o_mark};
    uint32_t ip = 0x7F000001;
    uint16_t port = 62976, hint = 0;
    pthread_t wt;
    int i, rc;
    setvbuf(stdout, NULL, _IOLBF, 0); /* keep output if timeout(1) kills us */
    for (i = 1; i < argc && argv[i][0] == '-'; i++) {
        const char *a = argv[i];
        if (i + 1 >= argc) {
            fprintf(stderr, "missing value for %s\n", a);
            return 2;
        }
        if (!strcmp(a, "--disc")) {
            char host[64];
            unsigned p;
            struct in_addr ia;
            if (sscanf(argv[++i], "%63[^:]:%u", host, &p) != 2 || !inet_aton(host, &ia))
                return 2;
            ip = ntohl(ia.s_addr);
            port = (uint16_t)p;
        } else if (!strcmp(a, "--hint")) {
            hint = (uint16_t)atoi(argv[++i]);
        } else if (!strcmp(a, "--ra")) {
            opt_ra_kib = (uint32_t)atoi(argv[++i]);
        } else if (!strcmp(a, "--slot")) {
            slot_bytes = (uint32_t)atoi(argv[++i]) * 1024u;
        } else if (!strcmp(a, "--pf")) {
            opt_pf = (uint32_t)atoi(argv[++i]);
        } else if (!strcmp(a, "--rlim")) {
            opt_rlim = (uint32_t)atoi(argv[++i]);
        } else if (!strcmp(a, "--rsize")) {
            opt_rsize = (uint32_t)atoi(argv[++i]);
        } else if (!strcmp(a, "--ops")) {
            opt_ops = (uint32_t)atoi(argv[++i]);
        } else if (!strcmp(a, "--seed")) {
            opt_seed = (uint32_t)atoi(argv[++i]);
        } else if (!strcmp(a, "--hook-at")) {
            opt_hook_at = strtoull(argv[++i], NULL, 0);
        } else if (!strcmp(a, "--hook-cmd")) {
            opt_hook_cmd = argv[++i];
        } else {
            fprintf(stderr, "unknown option %s\n", a);
            return 2;
        }
    }
    if (i + 2 >= argc)
        return 2;
    if (hc_open(&H, ip, port, hint, 10000) != 0) {
        fprintf(stderr, "connect failed\n");
        return 1;
    }
    H.copy_hook = copy_hook;
    ring_bytes = opt_ra_kib * 1024u;
    if (ring_bytes) {
        ring = aligned_alloc(64, ring_bytes);
        memset(ring, 0xCC, ring_bytes);
    }
    /* Same sizing as udpfs_fhi.c: prefetch keeps CONN_SLOTS - direct
     * depth - 2 (one mutating request, one spare/zombie) at most. */
    rp_init(&RP, &ops, ring, ring_bytes, slot_bytes,
            opt_pf ? opt_pf : (uint32_t)(CONN_SLOTS - RP_DIRECT_DEPTH - 2), opt_rlim);
    printf("connected: session %08x; ring %u KiB, %u slots, pf_max %u, rlim %u s\n", H.c.session_id,
           RP.ra.nslots * RP.ra.slot_bytes / 1024, RP.ra.nslots, RP.pf_max, opt_rlim);
    pthread_create(&wt, NULL, worker, NULL);
    if (!strcmp(argv[i], "seq"))
        rc = cmd_seq(argv[i + 1], argv[i + 2]);
    else if (!strcmp(argv[i], "random"))
        rc = cmd_random(argv[i + 1], argv[i + 2]);
    else
        rc = 2;
    stop_worker = 1;
    o_kick(NULL);
    pthread_join(wt, NULL);
    /* After the worker stopped, every prefetch it left in flight is still
     * armed (not completed early). */
    printf("exit: %u prefetches still in flight, violations %llu\n", RP.nfill, (unsigned long long)violations);
    /* ring stays allocated: the transport may still own fills in it */
    return rc;
}
