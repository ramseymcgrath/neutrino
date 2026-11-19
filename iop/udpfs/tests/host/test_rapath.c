/* rapath: the fhi read path over a fake, single-threaded transport. */
#include <stdlib.h>
#include <string.h>
#include "check.h"
#include "rapath.h"

#define FSECT512 (4096u * 4u) /* 8 MiB file in 512-byte sectors */
#define HANDLE 7
#define MAXREQ 64

static uint8_t disk[FSECT512 * 512u];
static uint32_t fake_now;
static int blackhole;          /* wait never completes; time runs */
static uint32_t armed_lo[RA_MAX_SLOTS], armed_len[RA_MAX_SLOTS];
static int narmed;
static uint32_t bad_copies, copies_into_ring;
static uint8_t *ring_base;
static uint32_t ring_len;

static struct
{
    int used, sent;
    uint32_t id;
    uint8_t *buf, *rhdr;
    uint32_t cap, rhcap;
    uint8_t hdr[16];
} R[MAXREQ];
static uint32_t next_id = 1, posted_max, nposted;

static void disk_fill(uint32_t seed)
{
    uint32_t i, x = seed;
    for (i = 0; i < sizeof(disk); i++) {
        x = x * 1103515245u + 12345u;
        disk[i] = (uint8_t)(x >> 16);
    }
}

static int find(uint32_t id)
{
    int i;
    for (i = 0; i < MAXREQ; i++)
        if (R[i].used && R[i].id == id)
            return i;
    return -1;
}

static int f_post(void *ctx, void *buf, uint32_t cap, void *rhdr, uint32_t rhcap, uint32_t *id)
{
    int i;
    (void)ctx;
    for (i = 0; i < MAXREQ; i++)
        if (!R[i].used)
            break;
    if (i == MAXREQ)
        return -6;
    R[i].used = 1;
    R[i].sent = 0;
    R[i].id = next_id++;
    R[i].buf = buf;
    R[i].cap = cap;
    R[i].rhdr = rhdr;
    R[i].rhcap = rhcap;
    *id = R[i].id;
    if (++nposted > posted_max)
        posted_max = nposted;
    return 0;
}

static int f_send(void *ctx, uint32_t id, const void *hdr, uint32_t hlen)
{
    int i = find(id);
    (void)ctx;
    CHECK(i >= 0 && hlen == 16);
    if (i < 0)
        return -4;
    memcpy(R[i].hdr, hdr, 16);
    R[i].sent = 1;
    return 0;
}

static void release(int i)
{
    R[i].used = 0;
    nposted--;
}

/* "DMA" into a posted buffer: ring memory must be armed. */
static void copy_in(uint8_t *dst, const uint8_t *src, uint32_t n)
{
    if (dst >= ring_base && dst < ring_base + ring_len) {
        uint32_t off = (uint32_t)(dst - ring_base);
        int j, ok = 0;
        copies_into_ring++;
        for (j = 0; j < narmed; j++)
            if (off >= armed_lo[j] && off + n <= armed_lo[j] + armed_len[j])
                ok = 1;
        if (!ok)
            bad_copies++;
    }
    memcpy(dst, src, n);
}

static int f_wait(void *ctx, uint32_t id, uint32_t timeout_ms, uint32_t *rhl)
{
    int i = find(id);
    uint32_t sec, cnt, n = 0;
    int32_t h;
    (void)ctx;
    if (i < 0)
        return RP_EGONE;
    if (blackhole) {
        fake_now += timeout_ms ? timeout_ms : 1000;
        return RP_ETIMEDOUT;
    }
    CHECK(R[i].sent);
    h = (int32_t)(R[i].hdr[4] | (R[i].hdr[5] << 8) | (R[i].hdr[6] << 16) | ((uint32_t)R[i].hdr[7] << 24));
    cnt = R[i].hdr[2] | (R[i].hdr[3] << 8);
    memcpy(&sec, R[i].hdr + 8, 4);
    CHECK_EQ(R[i].hdr[0], 0x28);
    CHECK_EQ(h, HANDLE);
    if (sec < FSECT512)
        n = (FSECT512 - sec < cnt ? FSECT512 - sec : cnt) * 512u;
    CHECK(n <= R[i].cap);
    if (n)
        copy_in(R[i].buf, disk + sec * 512u, n);
    memset(R[i].rhdr, 0, 8);
    R[i].rhdr[0] = 0x26;
    memcpy(R[i].rhdr + 4, &n, 4);
    *rhl = 8;
    fake_now += 1;
    release(i);
    return (int)n;
}

static int f_cancel(void *ctx, uint32_t id)
{
    int i = find(id);
    (void)ctx;
    if (i >= 0)
        release(i);
    return 0;
}

static int f_bwrite(void *ctx, int32_t h, uint32_t sector, const void *buf, uint32_t count)
{
    (void)ctx;
    CHECK_EQ(h, HANDLE);
    memcpy(disk + sector * 512u, buf, count * 512u);
    return (int)count;
}

static void f_nop(void *ctx)
{
    (void)ctx;
}

static uint32_t f_now(void *ctx)
{
    (void)ctx;
    return fake_now;
}

static void f_mark(void *ctx, const void *buf, uint32_t len, int armed)
{
    uint32_t off = (uint32_t)((const uint8_t *)buf - ring_base);
    int j;
    (void)ctx;
    if (armed) {
        CHECK(narmed < RA_MAX_SLOTS);
        armed_lo[narmed] = off;
        armed_len[narmed++] = len;
        return;
    }
    for (j = 0; j < narmed; j++)
        if (armed_lo[j] == off) {
            armed_lo[j] = armed_lo[--narmed];
            armed_len[j] = armed_len[narmed];
            return;
        }
    CHECK(0); /* disarm without arm */
}

static const rp_ops_t OPS = {NULL, f_post, f_send, f_wait, f_cancel, f_bwrite, f_nop, f_nop,
                             f_nop,  f_nop,  f_now,  f_mark};

static uint8_t ring[512 * 1024];
static uint8_t buf[256 * 1024];
static rp_t rp;

static void setup(uint32_t ring_bytes, uint32_t pf_max)
{
    memset(R, 0, sizeof(R));
    nposted = posted_max = 0;
    narmed = 0;
    bad_copies = copies_into_ring = 0;
    blackhole = 0;
    fake_now = 1000;
    disk_fill(1234);
    ring_base = ring;
    ring_len = ring_bytes;
    rp_init(&rp, &OPS, ring_bytes ? ring : NULL, ring_bytes, 64 * 1024, pf_max, 600);
}

static int read_check(uint32_t sec, uint32_t cnt)
{
    int r;
    memset(buf, 0xEE, cnt * 512u);
    r = rp_read(&rp, HANDLE, sec, buf, cnt);
    CHECK_EQ(r, cnt);
    return r == (int)cnt && memcmp(buf, disk + sec * 512u, cnt * 512u) == 0;
}

static void drain(void)
{
    int guard = 1000;
    while (rp_inflight(&rp) && guard--)
        rp_worker_step(&rp, 1000);
    CHECK_EQ(rp_inflight(&rp), 0);
    CHECK_EQ(nposted, 0);
}

/* cdvdman pattern with the worker keeping up: nearly all hits. */
static void test_sequential(void)
{
    uint32_t s;
    int bad = 0;
    setup(sizeof(ring), 11);
    CHECK_EQ(rp.ra.nslots, 8);
    for (s = 0; s + 32 <= FSECT512; s += 32) {
        bad += !read_check(s, 32);
        rp_worker_step(&rp, 1000);
    }
    drain();
    CHECK_EQ(bad, 0);
    printf("  seq: reads %u hits %u pending %u direct %u pf %u/%u short %u fail %u\n", rp.st.ring_reads, rp.st.hits,
           rp.st.pending_hits, rp.st.direct, rp.st.pf_ok, rp.st.pf_issued, rp.st.pf_short, rp.st.pf_fail);
    CHECK(rp.st.hits + rp.st.pending_hits > rp.st.ring_reads * 95 / 100);
    CHECK_EQ(rp.st.pf_fail, 0);
    CHECK(rp.st.pf_short <= 12); /* only the window past end of file */
    CHECK_EQ(bad_copies, 0);
    CHECK(copies_into_ring > 0);
    CHECK(posted_max <= 11 + RP_DIRECT_DEPTH);
}

/* No worker: demand reads find their range in flight and collect it. */
static void test_pending_no_worker(void)
{
    uint32_t s;
    int bad = 0;
    setup(sizeof(ring), 7);
    for (s = 0; s < 4096; s += 32)
        bad += !read_check(s, 32);
    CHECK_EQ(bad, 0);
    CHECK(rp.st.pending_hits > 0);
    CHECK(rp.st.taken_by_demand > 0);
    CHECK_EQ(rp.st.hits + rp.st.pending_hits + rp.st.direct, rp.st.ring_reads);
    CHECK(rp.st.direct <= 3);
    drain();
    CHECK_EQ(bad_copies, 0);
}

/* A write inside the prefetched window is never served stale. */
static void test_write_invalidates(void)
{
    static uint8_t w[64 * 512];
    uint32_t s;
    setup(sizeof(ring), 7);
    for (s = 0; s < 256; s += 32)
        CHECK(read_check(s, 32));
    rp_worker_step(&rp, 1000);
    memset(w, 0x5A, sizeof(w));
    CHECK_EQ(rp_write(&rp, HANDLE, 300, w, 10), 10); /* unaligned range */
    CHECK(read_check(256, 64));                      /* covers 300..309 */
    CHECK_EQ(buf[(300 - 256) * 512], 0x5A);
    for (s = 320; s < 1024; s += 32)
        CHECK(read_check(s, 32));
    rp_invalidate_file(&rp, HANDLE);
    CHECK(read_check(1024, 32));
    drain();
}

/* Unaligned reads, ring off, end of file. */
static void test_direct_paths(void)
{
    int r;
    setup(sizeof(ring), 7);
    CHECK(read_check(3, 5));
    CHECK(read_check(7, 300)); /* > one 64 KiB chunk, pipelined */
    setup(0, 7);               /* ra=0 */
    CHECK_EQ(rp.ra.nslots, 0);
    CHECK(read_check(0, 32));
    CHECK(read_check(32, 32));
    CHECK(read_check(64, 512));
    CHECK_EQ(rp.st.direct, 3);
    CHECK_EQ(nposted, 0);
    setup(sizeof(ring), 7);
    CHECK(read_check(FSECT512 - 64, 32));
    r = rp_read(&rp, HANDLE, FSECT512 - 32, buf, 64); /* short at EOF */
    CHECK_EQ(r, 32);
    drain();
}

/* Read limit: a blackholed server fails the read after rlim, cancels its
 * own requests, and the in-flight prefetches are not completed early. */
static void test_rlim(void)
{
    uint32_t s, t0;
    int r;
    setup(sizeof(ring), 7);
    for (s = 0; s < 128; s += 32)
        CHECK(read_check(s, 32));
    blackhole = 1;
    t0 = fake_now;
    r = rp_read(&rp, HANDLE, 2048, buf, 32); /* miss: direct */
    CHECK_EQ(r, RP_ERLIM);
    CHECK(fake_now - t0 >= 600000 && fake_now - t0 < 620000);
    CHECK(rp_inflight(&rp) > 0);
    CHECK_EQ(nposted, rp_inflight(&rp)); /* the direct request was cancelled */
    s = rp_read(&rp, HANDLE, 192, buf, 32) == RP_ERLIM; /* [48,80) in flight: waits, gives up */
    CHECK(s);
    CHECK(rp_inflight(&rp) > 0); /* prefetches stay with the worker */
    CHECK(rp.st.rlim_fail >= 2);
    blackhole = 0;
    CHECK(read_check(192, 32)); /* the link is back */
    drain();
    CHECK_EQ(bad_copies, 0);
}

int main(void)
{
    RUN(test_sequential);
    RUN(test_pending_no_worker);
    RUN(test_write_invalidates);
    RUN(test_direct_paths);
    RUN(test_rlim);
    return DONE("test_rapath");
}
