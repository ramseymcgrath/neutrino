#include <string.h>

#include "ministack_args.h"

#define MAX_ADDR_LEN 15 /* "255.255.255.255" */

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
    if (alen == 0 || alen > MAX_ADDR_LEN || 3 + alen + 1 > out_size)
        return -1;
    memcpy(out, "ip=", 3);
    memcpy(&out[3], addr, alen + 1);
    n = 3 + alen + 1;

    for (i = 0; i < arg_len; i += strlen(&args[i]) + 1) {
        const char *a = &args[i];
        int len = strlen(a) + 1;
        if (!strncmp(a, "ip=", 3) || !strncmp(a, "dhcp_prev=", 10))
            continue;
        if (n + len > out_size)
            return -1;
        memcpy(&out[n], a, len);
        n += len;
    }
    return n;
}
