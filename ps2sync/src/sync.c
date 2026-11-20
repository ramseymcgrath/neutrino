#include "sync.h"
#include "sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PATHLEN 320

sync_action_t sync_decide(int dest_exists, const uint8_t dest_sha[32], const uint8_t want[32])
{
    if (dest_exists && memcmp(dest_sha, want, 32) == 0)
        return ACT_SKIP;
    return ACT_COPY;
}

static void join(char *out, const char *a, const char *b)
{
    snprintf(out, PATHLEN, "%s/%s", a, b);
}

/* mkdir every component after "dev:/" (or after the first char). */
static int mkdir_p(const sync_cfg_t *cfg, const char *path)
{
    char tmp[PATHLEN];
    char *p;
    size_t n = strlen(path);

    if (n >= sizeof(tmp))
        return -1;
    memcpy(tmp, path, n + 1);
    p = strchr(tmp, ':');
    p = p ? p + 1 : tmp;
    while (*p == '/')
        p++;
    for (; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            cfg->fs->mkdir(cfg->fs->ctx, tmp);
            *p = '/';
        }
    }
    return cfg->fs->mkdir(cfg->fs->ctx, tmp);
}

static int mkdir_parent(const sync_cfg_t *cfg, const char *path)
{
    char tmp[PATHLEN];
    char *slash;
    snprintf(tmp, sizeof(tmp), "%s", path);
    slash = strrchr(tmp, '/');
    if (!slash)
        return 0;
    *slash = '\0';
    if (slash > tmp && slash[-1] == ':')
        return 0; /* parent is the device root */
    return mkdir_p(cfg, tmp);
}

struct runid_scan {
    int max;
};

static void runid_cb(void *u, const char *name, int is_dir)
{
    struct runid_scan *s = (struct runid_scan *)u;
    int v = 0;
    const char *c = name;
    if (!is_dir || !*name)
        return;
    for (; *c; c++) {
        if (*c < '0' || *c > '9')
            return;
        if (v > 9999999)
            return;
        v = v * 10 + (*c - '0');
    }
    if (v > s->max)
        s->max = v;
}

int sync_next_run_id(const sync_cfg_t *cfg)
{
    struct runid_scan s = {0};
    cfg->fs->list(cfg->fs->ctx, cfg->bak_root, runid_cb, &s);
    return s.max + 1;
}

int sync_load_manifest(const sync_cfg_t *cfg, manifest_t *m)
{
    char path[PATHLEN], err[128], hx_want[65], hx_got[65];
    uint8_t *txt = NULL, *sum = NULL, want[32], got[32];
    uint32_t tlen = 0, slen = 0;
    int r;

    join(path, cfg->src_root, "MANIFEST.sha256");
    cfg->log("Fetch %s\n", path);
    r = cfg->fs->read_all(cfg->fs->ctx, path, &sum, &slen, 4096);
    if (r < 0) {
        cfg->log("ERROR: cannot read %s (%d)\n", path, r);
        return -1;
    }
    if (manifest_parse_sumfile((const char *)sum, slen, want) < 0) {
        cfg->log("ERROR: %s is not '<sha256>  MANIFEST.txt'\n", path);
        free(sum);
        return -1;
    }
    free(sum);

    join(path, cfg->src_root, "MANIFEST.txt");
    cfg->log("Fetch %s\n", path);
    r = cfg->fs->read_all(cfg->fs->ctx, path, &txt, &tlen, 256 * 1024);
    if (r < 0) {
        cfg->log("ERROR: cannot read %s (%d)\n", path, r);
        return -1;
    }
    sha256(txt, tlen, got);
    if (memcmp(got, want, 32) != 0) {
        sha256_hex(want, hx_want);
        sha256_hex(got, hx_got);
        cfg->log("ERROR: manifest sha256 mismatch, nothing changed\n");
        cfg->log("  want %.16s... got %.16s... (%u bytes)\n", hx_want, hx_got, (unsigned)tlen);
        free(txt);
        return -1;
    }
    r = manifest_parse((const char *)txt, tlen, m, err, sizeof(err));
    free(txt);
    if (r < 0) {
        cfg->log("ERROR: manifest: %s\n", err);
        return -1;
    }
    sha256_hex(want, hx_want);
    cfg->log("Manifest OK: %d files, sha256 %.16s...\n", m->count, hx_want);
    return 0;
}

static int verify_file(const sync_cfg_t *cfg, const char *path, const uint8_t want[32], uint32_t want_len)
{
    uint8_t *b = NULL, got[32];
    uint32_t n = 0;
    int r = cfg->fs->read_all(cfg->fs->ctx, path, &b, &n, SYNC_MAX_FILE);
    if (r < 0)
        return r;
    sha256(b, n, got);
    free(b);
    if (n != want_len || memcmp(got, want, 32) != 0)
        return -100;
    return 0;
}

/* write + read back + sha256. 0 ok. */
static int write_verified(const sync_cfg_t *cfg, const char *path, const uint8_t *buf, uint32_t len,
                          const uint8_t sha[32], const char *what)
{
    int r = cfg->fs->write_all(cfg->fs->ctx, path, buf, len);
    if (r < 0) {
        cfg->log("  %s: write %s failed (%d)\n", what, path, r);
        return r;
    }
    r = verify_file(cfg, path, sha, len);
    if (r < 0) {
        cfg->log("  %s: read-back of %s %s (%d)\n", what, path, r == -100 ? "MISMATCH" : "failed", r);
        return r;
    }
    return 0;
}

int sync_one(const sync_cfg_t *cfg, const manifest_entry_t *e, sync_result_t *res)
{
    char src[PATHLEN], dst[PATHLEN], tmp[PATHLEN + 16], bak[PATHLEN], hx[65];
    uint8_t *old = NULL, *nw = NULL, old_sha[32] = {0}, got[32];
    uint32_t oldlen = 0, nwlen = 0;
    int have_old, r, rc = -1;

    if (strlen(cfg->src_root) + strlen(e->path) + 2 > PATHLEN - 16 ||
        strlen(cfg->bak_root) + strlen(e->path) + 8 > PATHLEN - 16) {
        cfg->log("FAIL %s: path too long\n", e->path);
        return -1;
    }
    join(src, cfg->src_root, e->path);
    join(dst, cfg->dst_root, e->path);
    snprintf(tmp, sizeof(tmp), "%s.sync-tmp", dst);

    /* 1. current destination */
    r = cfg->fs->read_all(cfg->fs->ctx, dst, &old, &oldlen, SYNC_MAX_FILE);
    if (r < 0 && r != SYNC_ENOENT) {
        cfg->log("FAIL %s: cannot read %s (%d)\n", e->path, dst, r);
        return -1;
    }
    have_old = (r == 0);
    if (have_old)
        sha256(old, oldlen, old_sha);
    if (sync_decide(have_old, old_sha, e->sha) == ACT_SKIP) {
        cfg->log("SKIP %s %u\n", e->path, (unsigned)oldlen);
        free(old);
        return 1;
    }

    /* 2. fetch source; must match the manifest (nothing on the drive changed yet) */
    r = cfg->fs->read_all(cfg->fs->ctx, src, &nw, &nwlen, SYNC_MAX_FILE);
    if (r < 0) {
        cfg->log("FAIL %s: fetch %s failed (%d)\n", e->path, src, r);
        goto out;
    }
    sha256(nw, nwlen, got);
    if (memcmp(got, e->sha, 32) != 0) {
        sha256_hex(got, hx);
        cfg->log("FAIL %s: source sha256 %.16s... != manifest (%u bytes)\n", e->path, hx, (unsigned)nwlen);
        goto out;
    }

    if (cfg->dry_run) {
        cfg->log("COPY %s %u (dry run: dest %s)\n", e->path, (unsigned)nwlen, have_old ? "differs" : "missing");
        rc = 2;
        goto out;
    }

    /* 3. back up the live file */
    if (have_old) {
        char rundir[PATHLEN];
        if (res->run_id == 0) {
            res->run_id = sync_next_run_id(cfg);
            snprintf(rundir, sizeof(rundir), "%s/%04d", cfg->bak_root, res->run_id);
            cfg->log("Backup dir %s\n", rundir);
        }
        snprintf(bak, sizeof(bak), "%s/%04d/%s", cfg->bak_root, res->run_id, e->path);
        mkdir_parent(cfg, bak);
        if (write_verified(cfg, bak, old, oldlen, old_sha, "backup") < 0) {
            cfg->log("FAIL %s: backup failed, live file untouched\n", e->path);
            goto out;
        }
    }

    /* 4. new content to <dst>.sync-tmp, verified */
    mkdir_parent(cfg, dst);
    cfg->fs->remove(cfg->fs->ctx, tmp);
    if (write_verified(cfg, tmp, nw, nwlen, e->sha, "tmp") < 0) {
        cfg->fs->remove(cfg->fs->ctx, tmp);
        cfg->log("FAIL %s: temp copy bad, live file untouched\n", e->path);
        goto out;
    }

    /* 5. swap in */
    if (have_old && (r = cfg->fs->remove(cfg->fs->ctx, dst)) < 0) {
        cfg->fs->remove(cfg->fs->ctx, tmp);
        cfg->log("FAIL %s: cannot remove old file (%d), live file untouched\n", e->path, r);
        goto out;
    }
    r = cfg->fs->rename(cfg->fs->ctx, tmp, dst);
    if (r < 0) {
        cfg->log("  rename failed (%d), writing %s directly\n", r, dst);
        r = cfg->fs->write_all(cfg->fs->ctx, dst, nw, nwlen);
    }
    if (r >= 0)
        r = verify_file(cfg, dst, e->sha, nwlen);
    if (r < 0) {
        cfg->log("  final read-back of %s %s (%d)\n", dst, r == -100 ? "MISMATCH" : "failed", r);
        if (have_old) {
            if (write_verified(cfg, dst, old, oldlen, old_sha, "restore") == 0)
                cfg->log("FAIL %s: old file restored\n", e->path);
            else
                cfg->log("FAIL %s: RESTORE FAILED, copy back %s by hand\n", e->path, bak);
        } else {
            cfg->fs->remove(cfg->fs->ctx, dst);
            cfg->log("FAIL %s: new file bad, removed\n", e->path);
        }
        cfg->fs->remove(cfg->fs->ctx, tmp);
        goto out;
    }
    cfg->fs->remove(cfg->fs->ctx, tmp); /* only left if rename failed */
    cfg->log("OK   %s %u%s\n", e->path, (unsigned)nwlen, have_old ? " (replaced)" : " (new)");
    rc = 0;
out:
    free(old);
    free(nw);
    return rc;
}

int sync_run(const sync_cfg_t *cfg, const manifest_t *m, sync_result_t *res)
{
    int i;
    memset(res, 0, sizeof(*res));
    for (i = 0; i < m->count; i++) {
        int r = sync_one(cfg, &m->e[i], res);
        if (r == 0)
            res->ok++;
        else if (r == 1)
            res->skip++;
        else if (r == 2)
            res->would++;
        else
            res->fail++;
    }
    return res->fail ? -1 : 0;
}
