/*
 * Parsers for the udpfs module arguments that name the server and its key
 * (server=, key=). Pure C, no libc; host-testable.
 */
#ifndef UDPFS_V2_NETARGS_H
#define UDPFS_V2_NETARGS_H

#include <stdint.h>

#define NA_KEY_LEN 16

/* "a.b.c.d" or "a.b.c.d:port". *ip in host byte order; *port is left alone
 * when the string has none. Returns 0, or -1 for anything malformed
 * (0.0.0.0, 255.255.255.255 and port 0 included). */
int na_parse_server(const char *s, uint32_t *ip, uint16_t *port);

/* Exactly 2 * NA_KEY_LEN hex digits. Returns 0 or -1. */
int na_parse_key(const char *s, uint8_t key[NA_KEY_LEN]);

/* If a starts with key ("server="), point *val past it and return 1. */
int na_arg_is(const char *a, const char *key, const char **val);

#endif
