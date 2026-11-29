#include <string.h>

#include "ministack_args.h"

#define MAX_ADDR_LEN 15 /* "255.255.255.255" */
/* "<addr>,mask=<addr>,gw=<addr>" */
#define MAX_SPEC_LEN (MAX_ADDR_LEN + 1 + 5 + MAX_ADDR_LEN + 1 + 3 + MAX_ADDR_LEN)

/* "a.b.c.d": four parts of one to three digits, each at most 255 */
static int is_addr(const char *s)
{
    int parts = 0, digits = 0, v = 0;

    for (;; s++) {
        if (*s >= '0' && *s <= '9') {
            v = v * 10 + (*s - '0');
            if (++digits > 3 || v > 255)
                return 0;
        } else if (*s == '.' || *s == 0) {
            if (digits == 0)
                return 0;
            parts++;
            digits = 0;
            v = 0;
            if (*s == 0)
                return parts == 4;
        } else {
            return 0;
        }
    }
}

int ministack_args_set_ip(const char *args, int arg_len, const char *addr, char *out, int out_size)
{
    int i, n, alen, dhcp = 0;

    for (i = 0; i < arg_len; i += strlen(&args[i]) + 1) {
        const char *a = &args[i];
        if (!strncmp(a, "ip=", 3))
            dhcp = !strcmp(a + 3, "dhcp"); /* the last ip= wins, as in ministack */
    }
    if (!dhcp)
        return 0; /* static or default address configured */

    alen = strlen(addr);
    if (alen == 0 || alen > MAX_SPEC_LEN || addr[0] == ',' || 3 + alen + 1 > out_size)
        return -1;
    /* "ip=" + addr, each comma becoming an argument separator */
    memcpy(out, "ip=", 3);
    memcpy(&out[3], addr, alen + 1);
    n = 3 + alen + 1;
    for (i = 3; i < n - 1; i++)
        if (out[i] == ',')
            out[i] = 0;
    /* every piece is a well-formed address: ministack would quietly turn a
     * bad one into something else (DHCP, or a guessed mask) */
    for (i = 0; i < n; i += strlen(&out[i]) + 1) {
        const char *a = &out[i];
        if (i == 0)
            a += 3;
        else if (!strncmp(a, "mask=", 5))
            a += 5;
        else if (!strncmp(a, "gw=", 3))
            a += 3;
        else
            return -1;
        if (!is_addr(a))
            return -1;
    }

    for (i = 0; i < arg_len; i += strlen(&args[i]) + 1) {
        const char *a = &args[i];
        int len = strlen(a) + 1;
        if (!strncmp(a, "ip=", 3) || !strncmp(a, "dhcp_prev=", 10) || !strncmp(a, "mask=", 5) ||
            !strncmp(a, "gw=", 3))
            continue;
        if (n + len > out_size)
            return -1;
        memcpy(&out[n], a, len);
        n += len;
    }
    return n;
}

int modargs_set(const char *args, int arg_len, const char *prefix, const char *value, char *out, int out_size)
{
    int i, n = 0, plen = strlen(prefix), vlen = strlen(value);

    if (vlen == 0)
        return -1;
    for (i = 0; i < arg_len; i += strlen(&args[i]) + 1) {
        const char *a = &args[i];
        int len = strlen(a) + 1;
        if (!strncmp(a, prefix, plen))
            continue;
        if (n + len > out_size)
            return -1;
        memcpy(&out[n], a, len);
        n += len;
    }
    if (n + plen + vlen + 1 > out_size)
        return -1;
    memcpy(&out[n], prefix, plen);
    memcpy(&out[n + plen], value, vlen + 1);
    return n + plen + vlen + 1;
}
