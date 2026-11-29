#include <string.h>

#include "ministack_args.h"

#define MAX_ADDR_LEN 15 /* "255.255.255.255" */
/* "<addr>,mask=<addr>,gw=<addr>" */
#define MAX_SPEC_LEN (MAX_ADDR_LEN + 1 + 5 + MAX_ADDR_LEN + 1 + 3 + MAX_ADDR_LEN)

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
    for (i = 3; i < n - 1; i++) {
        if (out[i] != ',')
            continue;
        out[i] = 0;
        if (strncmp(&out[i + 1], "mask=", 5) && strncmp(&out[i + 1], "gw=", 3))
            return -1;
    }
    if (strlen(out) > 3 + MAX_ADDR_LEN)
        return -1;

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
