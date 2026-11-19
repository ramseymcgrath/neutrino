/*
 * Read-ahead cache: a ring of fixed-size slots in caller-provided memory,
 * filled by prefetches for detected sequential streams. Sector = 2048 B.
 * No allocation, no IOP headers, no division except in ra_init.
 *
 * Caller protocol (one read of fid/lsn/nsect into dst):
 *   n = ra_lookup(ra, fid, lsn, nsect, dst);   // nsect on full hit, else 0
 *   if (n == 0) ... read directly into dst ...
 *   k = ra_on_read(ra, fid, lsn, nsect, req, max);  // after every read
 *   for each req[i]:
 *     buf = ra_fill_begin(ra, &req[i]);   // slot memory, req[i].nsect sectors
 *     ... issue async read of req[i].fid/lsn/nsect into buf ...
 *     (if it cannot be issued: ra_fill_done(ra, &req[i], 0))
 *   on completion: ra_fill_done(ra, &req[i], ok);  // ok: all sectors read
 *
 * A request returned by ra_on_read owns its slot until ra_fill_done; the
 * caller must call ra_fill_done exactly once per request. A short read
 * (end of file) must be reported as ok = 0.
 *
 * Writes: call ra_invalidate for the written range when the write's reply
 * arrives (required) and also when it is issued (recommended). At reply
 * time every fill begun earlier may have read pre-write data, because the
 * server may run a read before a write sent earlier whose packets were
 * lost: VALID slots are freed, FILLING ones are marked stale and dropped
 * by ra_fill_done. Fills begun after the reply always see the write. The
 * issue-time call only stops lookups from serving pre-write data while
 * the write is outstanding. Invalidate the whole file (lsn 0, nsect
 * 0xFFFFFFFF) when a handle (fid) is closed or reopened: fids are reused.
 *
 * Not thread-safe: the caller serializes all calls (e.g. one thread, or a
 * lock). memcpy in ra_lookup copies up to nsect*2048 bytes.
 */
#ifndef UDPFS_V2_RA_H
#define UDPFS_V2_RA_H

#include <stdint.h>

#define RA_SECTOR_SIZE  2048u
#define RA_SECTOR_SHIFT 11

#ifndef RA_MAX_SLOTS
#define RA_MAX_SLOTS 32
#endif
#define RA_MAX_STREAMS 4
#define RA_MAX_SLOT_BYTES (1024u * 1024u)

typedef struct
{
    uint32_t fid, lsn, nsect;
    int slot;
} ra_req_t;

#define RA_SLOT_FREE    0
#define RA_SLOT_FILLING 1 /* owned by a request; never returned by lookup */
#define RA_SLOT_VALID   2

typedef struct
{
    uint32_t fid, lsn, nsect; /* cached range */
    uint32_t stamp;           /* LRU clock; 0 = consumed (evict first) */
    uint8_t state;            /* RA_SLOT_* */
    uint8_t stale;            /* filling slot was invalidated */
} ra_slot_t;

typedef struct
{
    uint32_t fid;
    uint32_t next_lsn; /* lsn the next sequential read would start at */
    uint32_t pf_limit; /* no prefetch at/after this lsn (failed fill) */
    uint32_t stamp;    /* LRU clock for stream replacement */
    uint16_t run;      /* consecutive sequential reads */
    uint8_t used;
} ra_stream_t;

typedef struct
{
    uint32_t hits, misses, prefetches, fill_fail, stale_drop, evictions;
} ra_stats_t;

struct ra
{
    uint8_t *mem;
    uint32_t slot_bytes;
    uint32_t slot_sect;
    uint32_t ahead_sect; /* prefetch depth per stream */
    uint32_t nslots;     /* 0 = disabled */
    uint32_t clock;
    ra_slot_t slot[RA_MAX_SLOTS];
    ra_stream_t stream[RA_MAX_STREAMS];
    ra_stats_t st;
};
typedef struct ra ra_t;

/*
 * Use bytes of mem as slots of slot_bytes (a multiple of 2048, at most
 * 1 MiB); at most RA_MAX_SLOTS slots. Returns 0 (ra->nslots >= 1) or -1
 * with the cache disabled (all calls become no-ops / misses).
 */
int ra_init(ra_t *ra, void *mem, uint32_t bytes, uint32_t slot_bytes);

/* Copy nsect sectors into dst and return nsect if every sector is in
 * filled slots of fid; otherwise copy nothing and return 0. */
uint32_t ra_lookup(ra_t *ra, uint32_t fid, uint32_t lsn, uint32_t nsect, void *dst);

/* Feed one completed-or-served read to the stream detector. Returns the
 * number of prefetch requests written to out (0..max_out). */
int ra_on_read(ra_t *ra, uint32_t fid, uint32_t lsn, uint32_t nsect, ra_req_t *out, int max_out);

/* Slot memory for req (req->nsect sectors), or NULL if req is not a
 * pending fill. */
void *ra_fill_begin(ra_t *ra, const ra_req_t *req);

/* Fill finished: ok != 0 makes the slot visible to lookups unless it was
 * invalidated meanwhile; ok == 0 frees it. */
void ra_fill_done(ra_t *ra, const ra_req_t *req, int ok);

/* Drop every cached sector of fid in [lsn, lsn+nsect) (saturating). */
void ra_invalidate(ra_t *ra, uint32_t fid, uint32_t lsn, uint32_t nsect);

#endif
