#ifndef MINISTACK_ARGS_H
#define MINISTACK_ARGS_H

/**
 * Rewrite ministack's module arguments (NUL-separated strings, arg_len bytes
 * in total) that ask for DHCP (ip=dhcp) to use a fixed address instead:
 * "ip=<addr>" first, then every other argument except ip= and dhcp_prev=.
 *
 * @return new length written to out (> 0);
 *         0 when args do not ask for DHCP (static ip= or none: left alone,
 *         out untouched);
 *         -1 when addr is too long or the result does not fit in out
 */
int ministack_args_set_ip(const char *args, int arg_len, const char *addr, char *out, int out_size);

#endif
