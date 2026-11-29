/* Host tests for ministack_args.c (loader: hand a lease to ministack). */
#include <string.h>

#include "check.h"
#include "ministack_args.h"

/* Build a NUL-separated argument block from a NULL-terminated list. */
static int mk(char *buf, const char **list)
{
    int n = 0;
    for (; *list; list++) {
        strcpy(&buf[n], *list);
        n += strlen(*list) + 1;
    }
    return n;
}

static int same(const char *got, int got_len, const char **want)
{
    char buf[256];
    int n = mk(buf, want);
    return got_len == n && memcmp(got, buf, n) == 0;
}

static void test_replaces_dhcp(void)
{
    char in[256], out[256];
    const char *a[] = {"ip=dhcp", NULL};
    const char *w[] = {"ip=192.168.3.50", NULL};
    int n = ministack_args_set_ip(in, mk(in, a), "192.168.3.50", out, sizeof(out));
    CHECK(same(out, n, w));
}

static void test_keeps_other_args_drops_prev(void)
{
    char in[256], out[256];
    const char *a[] = {"foo=1", "ip=dhcp", "dhcp_prev=10.0.0.9", "bar=2", NULL};
    const char *w[] = {"ip=10.0.0.5", "foo=1", "bar=2", NULL};
    int n = ministack_args_set_ip(in, mk(in, a), "10.0.0.5", out, sizeof(out));
    CHECK(same(out, n, w));
}

static void test_no_ip_left_alone(void)
{
    char in[256], out[256];
    const char *a[] = {"foo=1", NULL};
    /* no ip= means ministack's default address, not DHCP */
    CHECK_EQ(ministack_args_set_ip(NULL, 0, "10.0.0.5", out, sizeof(out)), 0);
    CHECK_EQ(ministack_args_set_ip(in, mk(in, a), "10.0.0.5", out, sizeof(out)), 0);
}

static void test_last_ip_wins(void)
{
    char in[256], out[256];
    const char *a[] = {"ip=dhcp", "ip=10.1.1.1", NULL};
    const char *b[] = {"ip=10.1.1.1", "ip=dhcp", NULL};
    const char *w[] = {"ip=10.0.0.5", NULL};
    CHECK_EQ(ministack_args_set_ip(in, mk(in, a), "10.0.0.5", out, sizeof(out)), 0);
    CHECK(same(out, ministack_args_set_ip(in, mk(in, b), "10.0.0.5", out, sizeof(out)), w));
}

static void test_static_left_alone(void)
{
    char in[256], out[256];
    const char *a[] = {"ip=192.168.1.10", NULL};
    memset(out, 0x5a, sizeof(out));
    CHECK_EQ(ministack_args_set_ip(in, mk(in, a), "10.0.0.5", out, sizeof(out)), 0);
    CHECK_EQ((unsigned char)out[0], 0x5a); /* untouched */
}

static void test_bad_addr_and_overflow(void)
{
    char in[256], out[256], small[24];
    const char *a[] = {"ip=dhcp", "x=0123456789", NULL};
    int len = mk(in, a);

    CHECK_EQ(ministack_args_set_ip(in, len, "", out, sizeof(out)), -1);
    CHECK_EQ(ministack_args_set_ip(in, len, "1234567890.1234567", out, sizeof(out)), -1);
    /* "ip=10.0.0.5\0" fits in 24, plus "x=0123456789\0" (13) does not */
    CHECK_EQ(ministack_args_set_ip(in, len, "10.0.0.5", small, sizeof(small)), -1);
    CHECK(ministack_args_set_ip(in, len, "255.255.255.255", out, sizeof(out)) > 0);
}

static void test_lease_route_passed_on(void)
{
    char in[256], out[256];
    const char *a[] = {"ip=dhcp", "dhcp_fallback=10.0.0.9", "mask=255.0.0.0", "gw=10.9.9.9", NULL};
    const char *w[] = {"ip=192.168.3.50", "mask=255.255.255.0", "gw=192.168.3.1", "dhcp_fallback=10.0.0.9", NULL};
    const char *w2[] = {"ip=192.168.3.50", "gw=192.168.3.1", "dhcp_fallback=10.0.0.9", NULL};
    const char *w3[] = {"ip=192.168.3.50", "dhcp_fallback=10.0.0.9", NULL};
    int len = mk(in, a);

    CHECK(same(out, ministack_args_set_ip(in, len, "192.168.3.50,mask=255.255.255.0,gw=192.168.3.1", out, sizeof(out)), w));
    CHECK(same(out, ministack_args_set_ip(in, len, "192.168.3.50,gw=192.168.3.1", out, sizeof(out)), w2));
    /* the config's own mask=/gw= never survive: they belonged to no lease */
    CHECK(same(out, ministack_args_set_ip(in, len, "192.168.3.50", out, sizeof(out)), w3));
    /* longest possible spec fits */
    CHECK(ministack_args_set_ip(in, len, "255.255.255.255,mask=255.255.255.255,gw=255.255.255.255", out, sizeof(out)) > 0);
}

static void test_bad_spec(void)
{
    char in[256], out[256];
    const char *a[] = {"ip=dhcp", NULL};
    int len = mk(in, a);

    CHECK_EQ(ministack_args_set_ip(in, len, ",gw=10.0.0.1", out, sizeof(out)), -1);
    CHECK_EQ(ministack_args_set_ip(in, len, "10.0.0.5,ip=dhcp", out, sizeof(out)), -1);
    CHECK_EQ(ministack_args_set_ip(in, len, "10.0.0.5,dhcp_fallback=1.2.3.4", out, sizeof(out)), -1);
    CHECK_EQ(ministack_args_set_ip(in, len, "10.0.0.5,", out, sizeof(out)), -1);
    /* accepted before, then misread by ministack: an empty mask became a
     * guessed /24, "192.168..1" became 192.168.0.1 */
    CHECK_EQ(ministack_args_set_ip(in, len, "192.168.1.10,mask=,gw=192.168.1.1", out, sizeof(out)), -1);
    CHECK_EQ(ministack_args_set_ip(in, len, "192.168.1.10,gw=192.168..1", out, sizeof(out)), -1);
    CHECK_EQ(ministack_args_set_ip(in, len, "192.168.1.10,gw=192.168.1", out, sizeof(out)), -1);
    CHECK_EQ(ministack_args_set_ip(in, len, "192.168.1.10,gw=192.168.1.256", out, sizeof(out)), -1);
    CHECK_EQ(ministack_args_set_ip(in, len, "192.168.1.10,gw=192.168.1.1x", out, sizeof(out)), -1);
    CHECK_EQ(ministack_args_set_ip(in, len, "dhcp", out, sizeof(out)), -1);
    CHECK_EQ(ministack_args_set_ip(in, len, "10.0.0", out, sizeof(out)), -1);
    CHECK_EQ(ministack_args_set_ip(in, len, "10.0.0.5.6", out, sizeof(out)), -1);
    CHECK_EQ(ministack_args_set_ip(in, len, "1234567890.1234567,gw=10.0.0.1", out, sizeof(out)), -1);
    CHECK_EQ(ministack_args_set_ip(in, len, "255.255.255.255,mask=255.255.255.255,gw=255.255.255.2550", out, sizeof(out)), -1);
}

int main(void)
{
    RUN(test_replaces_dhcp);
    RUN(test_keeps_other_args_drops_prev);
    RUN(test_no_ip_left_alone);
    RUN(test_last_ip_wins);
    RUN(test_static_left_alone);
    RUN(test_bad_addr_and_overflow);
    RUN(test_lease_route_passed_on);
    RUN(test_bad_spec);
    return DONE("test_ministack_args");
}
