/* MANIFEST.txt parser. Format is sha256sum's output, one file per line:
 *   <64 hex sha256><space><space or '*'><relpath>
 * relpath is relative to the drive's neutrino/ folder ("modules/x.irx").
 * Blank lines and lines starting with '#' are ignored. */
#ifndef PS2SYNC_MANIFEST_H
#define PS2SYNC_MANIFEST_H

#include <stddef.h>
#include <stdint.h>

#define MANIFEST_MAX_ENTRIES 128
#define MANIFEST_MAX_PATH    160

typedef struct {
    uint8_t sha[32];
    char path[MANIFEST_MAX_PATH];
} manifest_entry_t;

typedef struct {
    int count;
    manifest_entry_t e[MANIFEST_MAX_ENTRIES];
} manifest_t;

/* Parse len bytes of text. Returns entry count (>= 1) on success. On error
 * returns -1 and writes a message (with the 1-based line number) to err. */
int manifest_parse(const char *text, size_t len, manifest_t *m, char *err, size_t errlen);

/* Check a relpath: non-empty, no leading '/', no '\\', no ':' , no "." or
 * ".." component, no empty component. Returns 0 if safe. */
int manifest_path_ok(const char *p);

/* Parse MANIFEST.sha256 (first 64 chars must be hex). 0 on success. */
int manifest_parse_sumfile(const char *text, size_t len, uint8_t out[32]);

#endif
