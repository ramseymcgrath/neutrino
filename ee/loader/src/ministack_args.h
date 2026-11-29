#ifndef MINISTACK_ARGS_H
#define MINISTACK_ARGS_H

/**
 * Rewrite ministack's module arguments (NUL-separated strings, arg_len bytes
 * in total) that ask for DHCP (ip=dhcp) to use a fixed address instead:
 * "ip=<addr>" first, then every other argument except ip=, dhcp_prev=, mask=
 * and gw=.
 *
 * addr is "a.b.c.d", optionally followed by the rest of a lease:
 * "a.b.c.d,mask=a.b.c.d,gw=a.b.c.d" (either or both, each becoming its own
 * argument). Without the router ministack cannot reach a server outside its
 * subnet, so pass it on whenever the lease had one.
 *
 * @return new length written to out (> 0);
 *         0 when args do not ask for DHCP (static ip= or none: left alone,
 *         out untouched);
 *         -1 when addr is malformed (every address in it must be a full
 *         dotted quad) or the result does not fit in out
 */
int ministack_args_set_ip(const char *args, int arg_len, const char *addr, char *out, int out_size);

/**
 * Set one "name=value" argument in a module's arguments (NUL-separated
 * strings, arg_len bytes in total; args may be NULL when arg_len is 0):
 * every argument that starts with prefix ("server=") is dropped and
 * prefix + value is appended.
 *
 * @return new length written to out, or -1 when value is empty or the
 *         result does not fit in out
 */
int modargs_set(const char *args, int arg_len, const char *prefix, const char *value, char *out, int out_size);

#endif
