/* Host unit tests for ps2sync: sha256, manifest parsing, the skip/copy
 * decision and the whole sync engine against an in-memory filesystem. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/manifest.h"
#include "../src/sha256.h"
#include "../src/sync.h"
#include "../src/yamlcfg.h"
#include "fakefs.h"

static int g_fail, g_checks;
#define CHECK(c)                                                              \
    do {                                                                      \
        g_checks++;                                                           \
        if (!(c)) {                                                           \
            g_fail++;                                                         \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #c); \
        }                                                                     \
    } while (0)

static int g_quiet = 1;
static char g_lastlog[8192];
static void tlog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void tlog(const char *fmt, ...)
{
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (strlen(g_lastlog) + strlen(line) < sizeof(g_lastlog))
        strcat(g_lastlog, line);
    if (!g_quiet)
        fputs(line, stdout);
}

static const char *hexof(const void *d, size_t n)
{
    static char out[65];
    uint8_t h[32];
    sha256(d, n, h);
    sha256_hex(h, out);
    return out;
}

/* ---------------- sha256 ---------------- */
static void test_sha256(void)
{
    sha256_ctx c;
    uint8_t h[32], p[32];
    char hx[65];
    static char mil[1000000];
    size_t i;

    CHECK(strcmp(hexof("", 0), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);
    CHECK(strcmp(hexof("abc", 3), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
    CHECK(strcmp(hexof("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56),
                 "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);
    CHECK(strcmp(hexof("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", 112),
                 "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1") == 0);
    memset(mil, 'a', sizeof(mil));
    /* incremental in odd chunk sizes */
    sha256_init(&c);
    for (i = 0; i < sizeof(mil);) {
        size_t n = (i % 7) * 13 + 1;
        if (n > sizeof(mil) - i)
            n = sizeof(mil) - i;
        sha256_update(&c, mil + i, n);
        i += n;
    }
    sha256_final(&c, h);
    sha256_hex(h, hx);
    CHECK(strcmp(hx, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") == 0);
    /* lengths around the padding boundary agree between one-shot and byte-wise */
    for (i = 50; i < 70; i++) {
        size_t j;
        sha256(mil, i, h);
        sha256_init(&c);
        for (j = 0; j < i; j++)
            sha256_update(&c, mil + j, 1);
        sha256_final(&c, p);
        CHECK(memcmp(h, p, 32) == 0);
    }
    CHECK(sha256_parse_hex("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD", p) == 0);
    sha256("abc", 3, h);
    CHECK(memcmp(h, p, 32) == 0);
    CHECK(sha256_parse_hex("zz7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", p) < 0);
    CHECK(sha256_parse_hex("ba78", p) < 0);
}

/* ---------------- manifest ---------------- */
#define H1 "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
#define H2 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

static int parse(const char *s, manifest_t *m, char *err)
{
    return manifest_parse(s, strlen(s), m, err, 128);
}

static void test_manifest(void)
{
    static manifest_t m;
    char err[128];
    uint8_t h[32];

    CHECK(parse(H1 "  modules/a.irx\n" H2 " *config/b.toml\r\n\n# comment\n", &m, err) == 2);
    CHECK(strcmp(m.e[0].path, "modules/a.irx") == 0);
    CHECK(strcmp(m.e[1].path, "config/b.toml") == 0);
    sha256("abc", 3, h);
    CHECK(memcmp(m.e[0].sha, h, 32) == 0);
    /* no trailing newline, "./" prefix (sha256sum run on ./x) */
    CHECK(parse(H1 "  ./modules/a.irx", &m, err) == 1 && strcmp(m.e[0].path, "modules/a.irx") == 0);
    /* paths with spaces are kept */
    CHECK(parse(H1 "  config/a b.toml\n", &m, err) == 1 && strcmp(m.e[0].path, "config/a b.toml") == 0);

    CHECK(parse("", &m, err) < 0);
    CHECK(parse("# only comment\n", &m, err) < 0);
    CHECK(parse("ba7816bf  modules/a.irx\n", &m, err) < 0);
    CHECK(parse(H1 " modules/a.irx\n", &m, err) < 0);          /* single space */
    CHECK(parse("zz" H1 "  x\n", &m, err) < 0);
    CHECK(parse(H1 "  \n", &m, err) < 0);                       /* empty path */
    CHECK(parse(H1 "  ../evil\n", &m, err) < 0);
    CHECK(parse(H1 "  a/../../evil\n", &m, err) < 0);
    CHECK(parse(H1 "  /abs\n", &m, err) < 0);
    CHECK(parse(H1 "  mass0:/x\n", &m, err) < 0);
    CHECK(parse(H1 "  a\\b\n", &m, err) < 0);
    CHECK(parse(H1 "  a//b\n", &m, err) < 0);
    CHECK(parse(H1 "  a/\n", &m, err) < 0);
    CHECK(parse(H1 "  a\n" H2 "  a\n", &m, err) < 0);           /* duplicate */
    CHECK(parse(H1 "  ok\ngarbage line\n", &m, err) < 0 && strstr(err, "line 2") != NULL);
    {
        /* a truncated/corrupted tail is rejected, not half-applied */
        const char bad[] = H1 "  a\n" H2 "  b\x01\x02\x00\n";
        CHECK(manifest_parse(bad, sizeof(bad) - 1, &m, err, sizeof(err)) < 0);
    }

    CHECK(manifest_parse_sumfile(H1 "  MANIFEST.txt\n", strlen(H1) + 15, h) == 0);
    CHECK(manifest_parse_sumfile(H1 "\n", strlen(H1) + 1, h) == 0);
    CHECK(manifest_parse_sumfile(H1, 64, h) == 0);
    CHECK(manifest_parse_sumfile(H1 "x", 65, h) < 0);
    CHECK(manifest_parse_sumfile("abc", 3, h) < 0);
}

/* ---------------- decision ---------------- */
static void test_decide(void)
{
    uint8_t a[32], b[32];
    sha256("a", 1, a);
    sha256("b", 1, b);
    CHECK(sync_decide(0, a, a) == ACT_COPY); /* missing */
    CHECK(sync_decide(1, a, a) == ACT_SKIP); /* identical */
    CHECK(sync_decide(1, b, a) == ACT_COPY); /* differs */
}

/* ---------------- full sync on the fake fs ---------------- */
static fakefs_t g_fs;
static vfs_t g_vfs;
static sync_cfg_t g_cfg;
static manifest_t g_m;

static const char *F1 = "modules/udpfs_ioman.irx";
static const char *F2 = "config/bsd-udpfs.toml";
static const char *F3 = "config/new-file.toml";
static const char C1[] = "IRX module bytes v2";
static const char C2[] = "name = \"UDPFS driver\"\nargs = [\"ip=192.168.3.5\"]\n";
static const char C3[] = "brand new\n";

static void put_src(const char *rel, const char *data)
{
    char p[320];
    snprintf(p, sizeof(p), "udpfs:/NEUTRINO-V2/%s", rel);
    fakefs_put(&g_fs, p, data, (uint32_t)strlen(data));
}

static void put_dst(const char *rel, const char *data)
{
    char p[320];
    snprintf(p, sizeof(p), "mass0:/neutrino/%s", rel);
    fakefs_put(&g_fs, p, data, (uint32_t)strlen(data));
}

static int dst_is(const char *rel, const char *data)
{
    char p[320];
    ff_node_t *n;
    snprintf(p, sizeof(p), "mass0:/neutrino/%s", rel);
    n = fakefs_get(&g_fs, p);
    return n && !n->is_dir && n->len == strlen(data) && memcmp(n->data, data, n->len) == 0;
}

static int exists(const char *p)
{
    return fakefs_get(&g_fs, p) != NULL;
}

static int count_tmp(void)
{
    int i, c = 0;
    for (i = 0; i < FF_MAX; i++)
        if (g_fs.n[i].used && strstr(g_fs.n[i].path, ".sync-tmp"))
            c++;
    return c;
}

static void make_manifest(void)
{
    char txt[1024] = "", line[256], sum[128];
    const char *files[3] = {F1, F2, F3};
    const char *data[3] = {C1, C2, C3};
    uint8_t h[32];
    char hx[65];
    int i;
    for (i = 0; i < 3; i++) {
        sha256(data[i], strlen(data[i]), h);
        sha256_hex(h, hx);
        snprintf(line, sizeof(line), "%s  %s\n", hx, files[i]);
        strcat(txt, line);
    }
    fakefs_put(&g_fs, "udpfs:/NEUTRINO-V2/MANIFEST.txt", txt, (uint32_t)strlen(txt));
    sha256(txt, strlen(txt), h);
    sha256_hex(h, hx);
    snprintf(sum, sizeof(sum), "%s  MANIFEST.txt\n", hx);
    fakefs_put(&g_fs, "udpfs:/NEUTRINO-V2/MANIFEST.sha256", sum, (uint32_t)strlen(sum));
}

/* fresh source share + drive with an existing neutrino/ (F1 old, F2 old) */
static void setup(int dry)
{
    fakefs_free(&g_fs);
    fakefs_init(&g_fs, &g_vfs);
    put_src(F1, C1);
    put_src(F2, C2);
    put_src(F3, C3);
    make_manifest();
    put_dst(F1, "IRX module bytes v1");
    put_dst(F2, "name = \"UDPFS driver\"\nargs = [\"ip=192.168.3.5\"]\x13\x37"); /* corrupted tail */
    fakefs_put(&g_fs, "mass0:/neutrino/neutrino.elf", "ELF", 3);
    g_cfg.fs = &g_vfs;
    g_cfg.log = tlog;
    g_cfg.src_root = "udpfs:/NEUTRINO-V2";
    g_cfg.dst_root = "mass0:/neutrino";
    g_cfg.bak_root = "mass0:/neutrino-bak";
    g_cfg.dry_run = dry;
    g_lastlog[0] = 0;
}

static void test_sync_full(void)
{
    sync_result_t r;
    ff_node_t *b;

    /* first run: 2 replaced (backed up), 1 new */
    setup(0);
    CHECK(sync_load_manifest(&g_cfg, &g_m) == 0);
    CHECK(g_m.count == 3);
    CHECK(sync_run(&g_cfg, &g_m, &r) == 0);
    CHECK(r.ok == 3 && r.skip == 0 && r.fail == 0 && r.would == 0);
    CHECK(r.run_id == 1);
    CHECK(dst_is(F1, C1) && dst_is(F2, C2) && dst_is(F3, C3));
    b = fakefs_get(&g_fs, "mass0:/neutrino-bak/0001/modules/udpfs_ioman.irx");
    CHECK(b && b->len == strlen("IRX module bytes v1") && memcmp(b->data, "IRX module bytes v1", b->len) == 0);
    CHECK(exists("mass0:/neutrino-bak/0001/config/bsd-udpfs.toml"));
    CHECK(!exists("mass0:/neutrino-bak/0001/config/new-file.toml")); /* nothing to back up */
    CHECK(count_tmp() == 0);
    CHECK(dst_is("neutrino.elf", "ELF")); /* untouched, no deletes */
    CHECK(strstr(g_lastlog, "OK   config/new-file.toml") != NULL);

    /* second run: everything identical -> SKIP, no writes at all */
    g_fs.writes = 0;
    g_lastlog[0] = 0;
    CHECK(sync_run(&g_cfg, &g_m, &r) == 0);
    CHECK(r.skip == 3 && r.ok == 0 && r.fail == 0);
    CHECK(g_fs.writes == 0 && r.run_id == 0);
    CHECK(strstr(g_lastlog, "SKIP modules/udpfs_ioman.irx") != NULL);

    /* run ids continue after the highest existing numeric dir */
    setup(0);
    fakefs_mkdir_p(&g_fs, "mass0:/neutrino-bak/0003");
    fakefs_mkdir_p(&g_fs, "mass0:/neutrino-bak/notes");
    fakefs_put(&g_fs, "mass0:/neutrino-bak/0099", "file not dir", 12);
    CHECK(sync_next_run_id(&g_cfg) == 4);
    CHECK(sync_load_manifest(&g_cfg, &g_m) == 0);
    CHECK(sync_run(&g_cfg, &g_m, &r) == 0 && r.run_id == 4);
    CHECK(exists("mass0:/neutrino-bak/0004/config/bsd-udpfs.toml"));
}

static void test_sync_fresh_drive(void)
{
    sync_result_t r;
    /* drive without neutrino/ at all: dirs get created, no backup dir */
    fakefs_free(&g_fs);
    fakefs_init(&g_fs, &g_vfs);
    put_src(F1, C1);
    put_src(F2, C2);
    put_src(F3, C3);
    make_manifest();
    CHECK(sync_load_manifest(&g_cfg, &g_m) == 0);
    CHECK(sync_run(&g_cfg, &g_m, &r) == 0 && r.ok == 3 && r.run_id == 0);
    CHECK(dst_is(F1, C1) && dst_is(F2, C2) && dst_is(F3, C3));
    CHECK(!exists("mass0:/neutrino-bak"));
}

static void test_sync_dry(void)
{
    sync_result_t r;
    setup(1);
    put_dst(F3, C3); /* identical -> SKIP */
    g_fs.writes = 0;
    CHECK(sync_load_manifest(&g_cfg, &g_m) == 0);
    CHECK(sync_run(&g_cfg, &g_m, &r) == 0);
    CHECK(r.would == 2 && r.skip == 1 && r.ok == 0 && r.fail == 0);
    CHECK(g_fs.writes == 0 && g_fs.removes == 0 && g_fs.renames == 0);
    CHECK(!exists("mass0:/neutrino-bak"));
    CHECK(strstr(g_lastlog, "COPY config/bsd-udpfs.toml") != NULL);
    /* dry run still catches a bad source */
    setup(1);
    put_src(F1, "tampered");
    CHECK(sync_load_manifest(&g_cfg, &g_m) == 0);
    CHECK(sync_run(&g_cfg, &g_m, &r) < 0 && r.fail == 1 && r.would == 2);
}

static void test_sync_failures(void)
{
    sync_result_t r;

    /* manifest does not match MANIFEST.sha256 -> abort, nothing written */
    setup(0);
    fakefs_put(&g_fs, "udpfs:/NEUTRINO-V2/MANIFEST.txt", "x", 1);
    g_fs.writes = 0;
    CHECK(sync_load_manifest(&g_cfg, &g_m) < 0);
    CHECK(strstr(g_lastlog, "mismatch") != NULL);
    /* missing manifest */
    setup(0);
    g_fs.fail_read = "MANIFEST.sha256";
    CHECK(sync_load_manifest(&g_cfg, &g_m) < 0);

    /* source bytes differ from the manifest (transport corruption) */
    setup(0);
    CHECK(sync_load_manifest(&g_cfg, &g_m) == 0);
    put_src(F2, "name = \"UDPFS driver\"\nargs = [\"ip=192.168.3.5\"]XX");
    g_fs.writes = 0;
    CHECK(sync_run(&g_cfg, &g_m, &r) < 0);
    CHECK(r.fail == 1 && r.ok == 2);
    CHECK(dst_is(F2, "name = \"UDPFS driver\"\nargs = [\"ip=192.168.3.5\"]\x13\x37"));
    CHECK(!exists("mass0:/neutrino-bak/0001/config/bsd-udpfs.toml"));

    /* source fetch fails (server gone) */
    setup(0);
    CHECK(sync_load_manifest(&g_cfg, &g_m) == 0);
    g_fs.fail_read = "udpfs:/NEUTRINO-V2/config";
    CHECK(sync_run(&g_cfg, &g_m, &r) < 0 && r.fail == 2 && r.ok == 1);
    CHECK(dst_is(F1, C1));

    /* destination unreadable (I/O error, not missing) -> FAIL, no write */
    setup(0);
    CHECK(sync_load_manifest(&g_cfg, &g_m) == 0);
    g_fs.fail_read = "mass0:/neutrino/modules";
    CHECK(sync_run(&g_cfg, &g_m, &r) < 0 && r.fail == 1);
    g_fs.fail_read = NULL;
    CHECK(dst_is(F1, "IRX module bytes v1"));

    /* tmp copy reads back wrong -> FAIL, live untouched, tmp removed */
    setup(0);
    CHECK(sync_load_manifest(&g_cfg, &g_m) == 0);
    g_fs.corrupt_write = "bsd-udpfs.toml.sync-tmp";
    CHECK(sync_run(&g_cfg, &g_m, &r) < 0 && r.fail == 1 && r.ok == 2);
    CHECK(dst_is(F2, "name = \"UDPFS driver\"\nargs = [\"ip=192.168.3.5\"]\x13\x37"));
    CHECK(count_tmp() == 0);

    /* backup cannot be written -> FAIL, live untouched */
    setup(0);
    CHECK(sync_load_manifest(&g_cfg, &g_m) == 0);
    g_fs.fail_write = "neutrino-bak";
    CHECK(sync_run(&g_cfg, &g_m, &r) < 0 && r.fail == 2 && r.ok == 1);
    CHECK(dst_is(F1, "IRX module bytes v1") && dst_is(F3, C3));

    /* backup reads back wrong -> FAIL, live untouched */
    setup(0);
    CHECK(sync_load_manifest(&g_cfg, &g_m) == 0);
    g_fs.corrupt_write = "neutrino-bak/0001/modules";
    CHECK(sync_run(&g_cfg, &g_m, &r) < 0 && r.fail == 1 && r.ok == 2);
    CHECK(dst_is(F1, "IRX module bytes v1"));

    /* old file cannot be removed -> FAIL, live untouched, tmp cleaned */
    setup(0);
    CHECK(sync_load_manifest(&g_cfg, &g_m) == 0);
    g_fs.fail_remove = "mass0:/neutrino/modules/udpfs_ioman.irx";
    CHECK(sync_run(&g_cfg, &g_m, &r) < 0 && r.fail == 1);
    g_fs.fail_remove = NULL;
    CHECK(dst_is(F1, "IRX module bytes v1"));
    /* the tmp remove also matched fail_remove; a stale tmp may remain and is
     * replaced on the next run */
    CHECK(sync_run(&g_cfg, &g_m, &r) == 0 && r.ok == 1 && r.skip == 2);
    CHECK(count_tmp() == 0 && dst_is(F1, C1));

    /* rename unsupported -> direct write fallback, still verified */
    setup(0);
    CHECK(sync_load_manifest(&g_cfg, &g_m) == 0);
    g_fs.fail_rename = 1;
    CHECK(sync_run(&g_cfg, &g_m, &r) == 0 && r.ok == 3);
    CHECK(dst_is(F1, C1) && dst_is(F2, C2) && dst_is(F3, C3));
    CHECK(count_tmp() == 0);

    /* rename fails AND the direct write is bad -> old file restored */
    setup(0);
    CHECK(sync_load_manifest(&g_cfg, &g_m) == 0);
    g_fs.fail_rename = 1;
    g_fs.corrupt_write = "mass0:/neutrino/config/bsd-udpfs.toml";
    g_fs.corrupt_skip = 1; /* let the .sync-tmp write through */
    g_fs.corrupt_write_count = 1;
    CHECK(sync_run(&g_cfg, &g_m, &r) < 0 && r.fail == 1 && r.ok == 2);
    CHECK(dst_is(F2, "name = \"UDPFS driver\"\nargs = [\"ip=192.168.3.5\"]\x13\x37"));
    CHECK(strstr(g_lastlog, "old file restored") != NULL);
    CHECK(count_tmp() == 0);

    /* same, but for a new file: the bad file is removed */
    setup(0);
    CHECK(sync_load_manifest(&g_cfg, &g_m) == 0);
    g_fs.fail_rename = 1;
    g_fs.corrupt_write = "mass0:/neutrino/config/new-file.toml";
    g_fs.corrupt_skip = 1;
    g_fs.corrupt_write_count = 1;
    CHECK(sync_run(&g_cfg, &g_m, &r) < 0 && r.fail == 1);
    CHECK(!exists("mass0:/neutrino/config/new-file.toml"));

    /* stale tmp from an interrupted run is overwritten */
    setup(0);
    fakefs_put(&g_fs, "mass0:/neutrino/modules/udpfs_ioman.irx.sync-tmp", "junk", 4);
    CHECK(sync_load_manifest(&g_cfg, &g_m) == 0);
    CHECK(sync_run(&g_cfg, &g_m, &r) == 0 && r.ok == 3);
    CHECK(count_tmp() == 0 && dst_is(F1, C1));
}

/* -m MANIFEST.txt MANIFEST.sha256: check a real manifest pair */
static int check_real(const char *txtp, const char *sump)
{
    static manifest_t m;
    static char txt[256 * 1024], sum[256];
    char err[128], hx[65];
    uint8_t want[32], got[32];
    size_t tl, sl;
    int i, n;
    FILE *f = fopen(txtp, "rb"), *g = fopen(sump, "rb");
    if (!f || !g)
        return 2;
    tl = fread(txt, 1, sizeof(txt), f);
    sl = fread(sum, 1, sizeof(sum), g);
    fclose(f);
    fclose(g);
    if (manifest_parse_sumfile(sum, sl, want) < 0)
        return printf("bad sum file\n"), 1;
    sha256(txt, tl, got);
    if (memcmp(want, got, 32))
        return printf("manifest sha256 mismatch\n"), 1;
    n = manifest_parse(txt, tl, &m, err, sizeof(err));
    if (n < 0)
        return printf("parse: %s\n", err), 1;
    for (i = 0; i < n; i++) {
        sha256_hex(m.e[i].sha, hx);
        printf("%s  %s\n", hx, m.e[i].path);
    }
    printf("manifest OK: %d entries\n", n);
    return 0;
}

static int yget(const char *text, const char *name, char *out, uint32_t n)
{
    return yamlcfg_get(text, (uint32_t)strlen(text), name, out, n);
}

static void test_yamlcfg(void)
{
    static const char y[] =
        "mode: udpfs # only this\r\n"
        "#udpfs_server: 10.0.0.1\n"
        "$udpfs_key: 11111111111111111111111111111111\n"
        "  udpfs_server:   203.0.113.7:62977   # home\n"
        "udpfs_ip: dhcp\n"
        "udpfs_ipx: nope\n"
        "udpfs_gw:\n"
        "udpfs_mask:    # nothing\n"
        "title: a#1 game # as YAML: '#' starts a comment only after a blank\n"
        "udpfs_key: 000102030405060708090a0b0c0d0e0f";
    char v[40];

    CHECK(yget(y, "udpfs_server", v, sizeof(v)) == 1 && !strcmp(v, "203.0.113.7:62977"));
    CHECK(yget(y, "mode", v, sizeof(v)) == 1 && !strcmp(v, "udpfs"));
    CHECK(yget(y, "udpfs_ip", v, sizeof(v)) == 1 && !strcmp(v, "dhcp")); /* not udpfs_ipx */
    /* last line, no newline; the disabled ($) one above does not count */
    CHECK(yget(y, "udpfs_key", v, sizeof(v)) == 1 && !strcmp(v, "000102030405060708090a0b0c0d0e0f"));
    CHECK(yget(y, "title", v, sizeof(v)) == 1 && !strcmp(v, "a#1 game"));
    CHECK(yget(y, "udpfs_gw", v, sizeof(v)) == 0);   /* empty */
    CHECK(yget(y, "udpfs_mask", v, sizeof(v)) == 0); /* only a comment */
    CHECK(yget(y, "udpfs", v, sizeof(v)) == 0);      /* a prefix of other names */
    CHECK(yget(y, "missing", v, sizeof(v)) == 0);
    CHECK(yget("", "mode", v, sizeof(v)) == 0);
    CHECK(yget(y, "udpfs_key", v, 32) == -1); /* 32 chars need 33 bytes */
    CHECK(yget(y, "udpfs_key", v, 33) == 1);
    CHECK(yget("a: 1\na: 2\n", "a", v, sizeof(v)) == 1 && !strcmp(v, "2")); /* last wins */
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "-m") == 0)
        return check_real(argv[2], argv[3]);
    if (argc > 1 && strcmp(argv[1], "-v") == 0)
        g_quiet = 0;
    test_sha256();
    test_yamlcfg();
    test_manifest();
    test_decide();
    test_sync_full();
    test_sync_fresh_drive();
    test_sync_dry();
    test_sync_failures();
    fakefs_free(&g_fs);
    printf("%d checks, %d failed\n", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
