/* ps2sync engine: platform independent. The PS2 build plugs in fileXio
 * (vfs_ps2.c), the host tests plug in an in-memory fake (tests/fakefs.c). */
#ifndef PS2SYNC_SYNC_H
#define PS2SYNC_SYNC_H

#include <stdint.h>

#include "manifest.h"

#define SYNC_MAX_FILE (16u * 1024u * 1024u)
#define SYNC_ENOENT   (-2) /* vfs read_all: file does not exist */

typedef struct vfs {
    void *ctx;
    /* Whole file into a malloc'd buffer (caller free()s it).
     * 0 = ok, SYNC_ENOENT = missing, other < 0 = error. */
    int (*read_all)(void *ctx, const char *path, uint8_t **buf, uint32_t *len, uint32_t max);
    /* Create/truncate, write all, close. 0 = ok. */
    int (*write_all)(void *ctx, const char *path, const uint8_t *buf, uint32_t len);
    int (*remove)(void *ctx, const char *path);
    int (*rename)(void *ctx, const char *from, const char *to);
    /* 0 = created or already a directory. */
    int (*mkdir)(void *ctx, const char *path);
    /* Calls cb for each entry of dir. < 0 if dir cannot be opened. */
    int (*list)(void *ctx, const char *dir, void (*cb)(void *u, const char *name, int is_dir), void *u);
} vfs_t;

typedef void (*sync_log_fn)(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

typedef struct {
    vfs_t *fs;
    sync_log_fn log;
    const char *src_root; /* "udpfs:/NEUTRINO-V2"  */
    const char *dst_root; /* "mass0:/neutrino"     */
    const char *bak_root; /* "mass0:/neutrino-bak" */
    int dry_run;
} sync_cfg_t;

typedef struct {
    int ok, skip, fail, would; /* would = dry run: would copy */
    int run_id;                /* backup dir number used, 0 = none made */
} sync_result_t;

typedef enum { ACT_SKIP, ACT_COPY } sync_action_t;

/* The skip/copy decision: SKIP only if the destination exists and its
 * sha256 equals the manifest's. */
sync_action_t sync_decide(int dest_exists, const uint8_t dest_sha[32], const uint8_t want[32]);

/* Next backup run id: 1 + the largest all-digit directory name in bak_root
 * (1 if bak_root is missing or empty). */
int sync_next_run_id(const sync_cfg_t *cfg);

/* Fetch src_root/MANIFEST.txt and MANIFEST.sha256, check the manifest's
 * sha256, parse it. 0 on success; on failure logs why and returns < 0.
 * Nothing is written. */
int sync_load_manifest(const sync_cfg_t *cfg, manifest_t *m);

/* Process every entry. Returns 0 if no file failed. */
int sync_run(const sync_cfg_t *cfg, const manifest_t *m, sync_result_t *res);

/* One entry (exposed for tests). Returns ACT result code:
 * 0 = OK (copied), 1 = SKIP, 2 = WOULD (dry run), < 0 = FAIL. */
int sync_one(const sync_cfg_t *cfg, const manifest_entry_t *e, sync_result_t *res);

#endif
