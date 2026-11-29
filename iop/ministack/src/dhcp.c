/*
 * DHCP client: one blocking exchange at module start (see dhcp.h).
 *
 * Threads:
 *   - caller (_start): builds and sends every message, waits for replies.
 *   - smap RX thread: dhcp_rx reads and parses a reply, then queues it
 *     (g_q, tagged with the xid it matched). It never sends.
 * The queue is guarded by disabling interrupts, which keeps the RX thread
 * (woken by the adapter interrupt) from running during a push or pop.
 *
 * Buffers are allocated for the exchange and freed afterwards, so the client
 * costs no resident RAM beyond its code.
 */
#include <intrman.h>
#include <sysmem.h>
#include <sysclib.h>
#include <thbase.h>

#include "dhcp.h"
#include "main.h"
#include "ministack_arp.h"
#include "ministack_ip.h"
#include "ministack_udp.h"
#include "smap.h"

/* First two DHCP bytes ride in pkt.align, the rest is sent from tx + 4 and
 * read into rx + 4: smap moves data in 32-bit words, so both must be
 * 4-byte aligned, and it may touch up to 3 bytes past the length. */
typedef struct
{
    udp_packet_t pkt;
    uint8_t tx[2 + DHCP_MIN_MSG + 2];
    uint8_t rx[2 + DHCP_MAX_MSG + 4];
} dhcp_bufs_t;

#define ETH_IP_UDP_LEN 42 /* payload offset in the frame (IP header without options) */
#define PRE_READ_LEN   44 /* bytes smap pre-reads: ETH_IP_UDP_LEN + pkt.align */

#define RXQ_LEN 4 /* replies waiting for the caller; more are dropped */

static dhcp_bufs_t *g_b;
static udp_socket_t *g_sock;
static uint8_t g_mac[6];
static volatile uint32_t g_xid;
static struct
{
    dhcp_reply_t r;
    uint32_t xid; /* transaction the reply was parsed for */
} g_q[RXQ_LEN];
static unsigned int g_q_head, g_q_count;

static uint32_t now_ms(void)
{
    iop_sys_clock_t clk;
    u32 sec, usec;

    GetSystemTime(&clk);
    SysClock2USec(&clk, &sec, &usec);
    return sec * 1000 + usec / 1000;
}

static int dhcp_rx(udp_socket_t *socket, void *arg, const uint8_t *hdr, uint16_t hdr_len)
{
    const udp_packet_t *p = (const udp_packet_t *)hdr;
    dhcp_reply_t r;
    uint32_t xid = g_xid; /* a reply parsed for an older xid is dropped at pop */
    uint16_t iplen, ulen, n;
    int st;

    (void)socket;
    (void)arg;

    if (g_b == NULL || hdr_len < PRE_READ_LEN)
        return -1;
    if (p->ip.hlen != 0x45 || ntohs(p->udp.port_src) != DHCP_SERVER_PORT)
        return -1;
    /* The callback gets no frame length; bound the UDP length by the IP
     * total length so a short frame with a large udp.len is not read past */
    iplen = ntohs(p->ip.len);
    ulen = ntohs(p->udp.len);
    if (ulen < 8 + DHCP_OPTS_OFF || iplen < 20 + 8 || ulen > iplen - 20)
        return -1;
    n = ulen - 8;
    if (n > DHCP_MAX_MSG)
        n = DHCP_MAX_MSG;

    /* The frame is read front to back only: take the first two bytes from
     * the pre-read header and continue at offset 44. */
    memcpy(&g_b->rx[2], &p->align, 2);
    smap_fifo_read(PRE_READ_LEN, &g_b->rx[4], (n - 2 + 3) & ~3u);

    if (dhcp_parse(&g_b->rx[2], n, xid, g_mac, &r) != 0)
        return -1;

    CpuSuspendIntr(&st);
    if (g_q_count < RXQ_LEN) {
        unsigned int slot = (g_q_head + g_q_count) % RXQ_LEN;
        g_q[slot].r = r;
        g_q[slot].xid = xid;
        g_q_count++;
    }
    CpuResumeIntr(st);
    return 0;
}

/* Take the oldest queued reply for the current transaction. */
static int dhcp_pop(dhcp_reply_t *out)
{
    int st, ok = 0;

    CpuSuspendIntr(&st);
    while (g_q_count > 0) {
        unsigned int slot = g_q_head;
        g_q_head = (g_q_head + 1) % RXQ_LEN;
        g_q_count--;
        if (g_q[slot].xid == g_xid) {
            *out = g_q[slot].r;
            ok = 1;
            break;
        }
    }
    CpuResumeIntr(st);
    return ok;
}

static void dhcp_send(uint8_t type, uint32_t req_ip, uint32_t server_id, uint32_t t0)
{
    uint32_t secs = (now_ms() - t0) / 1000;
    int n;

    n = dhcp_build(&g_b->tx[2], sizeof(g_b->tx) - 2, type, g_xid,
                   secs > 0xffff ? 0xffff : (uint16_t)secs, g_mac, req_ip, server_id);
    if (n < 0)
        return;

    /* Our address is 0.0.0.0 here, which udp_packet_init puts in the source */
    udp_packet_init(&g_b->pkt, 0xFFFFFFFF, DHCP_SERVER_PORT);
    memcpy(&g_b->pkt.align, &g_b->tx[2], 2);
    udp_packet_send_ll(g_sock, &g_b->pkt, 2, &g_b->tx[4], (uint16_t)(n - 2));
}

/* Wait up to timeout_ms for a reply of type want (or a NAK when nak_ok).
 * server != 0: ignore replies that name another server (RFC 2131 4.4.1:
 * after SELECTING, only the chosen server's ACK/NAK counts). */
static int dhcp_wait(uint8_t want, int nak_ok, uint32_t server, uint32_t timeout_ms,
                     dhcp_reply_t *out)
{
    uint32_t start = now_ms();

    for (;;) {
        /* Checked before the timeout so a reply that arrived during the
         * last sleep is taken instead of triggering another retransmit */
        if (dhcp_pop(out)) {
            if (server != 0 && out->server_id != 0 && out->server_id != server)
                continue;
            if (out->type == want || (nak_ok && out->type == DHCPNAK))
                return out->type;
            continue; /* e.g. a second OFFER while waiting for the ACK */
        }
        if (now_ms() - start >= timeout_ms)
            return -1;
        DelayThread(10 * 1000);
    }
}

static void new_xid(void)
{
    int st;

    CpuSuspendIntr(&st);
    g_xid = (g_xid * 1103515245u + 12345u) ^ now_ms();
    g_q_count = 0;
    CpuResumeIntr(st);
}

/* RFC 2131 4.1 suggests 4, 8, 16... s; a console waiting at boot wants
 * faster first retries. Total: 15 s for DISCOVER, 7 s for REQUEST. */
static const uint16_t discover_ms[] = {1000, 2000, 4000, 4000, 4000};
static const uint16_t request_ms[]  = {1000, 2000, 4000};
#define MAX_RESTARTS 3

static int dhcp_run(uint32_t prev_ip, dhcp_reply_t *lease)
{
    uint32_t t0 = now_ms();
    dhcp_reply_t offer, r;
    unsigned int i, cycle;

    if (prev_ip != 0) {
        /* INIT-REBOOT: confirm the previous address; on NAK or silence fall
         * back to DISCOVER */
        new_xid();
        for (i = 0; i < 2; i++) {
            int t;
            dhcp_send(DHCPREQUEST, prev_ip, 0, t0);
            t = dhcp_wait(DHCPACK, 1, 0, request_ms[i], &r);
            if (t == DHCPACK && r.yiaddr == prev_ip) {
                *lease = r;
                return 0;
            }
            if (t >= 0)
                break; /* NAK, or an ACK for another address */
        }
        M_PRINTF("dhcp: previous address not confirmed\n");
    }

    for (cycle = 0; cycle < MAX_RESTARTS; cycle++) {
        int got_offer = 0;

        new_xid();
        for (i = 0; i < sizeof(discover_ms) / sizeof(discover_ms[0]); i++) {
            dhcp_send(DHCPDISCOVER, 0, 0, t0);
            if (dhcp_wait(DHCPOFFER, 0, 0, discover_ms[i], &offer) == DHCPOFFER) {
                got_offer = 1;
                break;
            }
        }
        if (!got_offer) {
            M_PRINTF("dhcp: no offer\n");
            return -1;
        }

        for (i = 0; i < sizeof(request_ms) / sizeof(request_ms[0]); i++) {
            int t;
            dhcp_send(DHCPREQUEST, offer.yiaddr, offer.server_id, t0);
            t = dhcp_wait(DHCPACK, 1, offer.server_id, request_ms[i], &r);
            if (t == DHCPACK && r.yiaddr == offer.yiaddr) {
                if (r.server_id == 0)
                    r.server_id = offer.server_id;
                *lease = r;
                return 0;
            }
            if (t == DHCPNAK)
                break;
        }
        M_PRINTF("dhcp: request not acknowledged, restarting\n");
    }
    return -1;
}

static void print_ip(const char *label, uint32_t ip)
{
    M_PRINTF("dhcp: %s %u.%u.%u.%u\n", label,
             (unsigned)(ip >> 24), (unsigned)(ip >> 16) & 0xff,
             (unsigned)(ip >> 8) & 0xff, (unsigned)ip & 0xff);
}

int dhcp_acquire(uint32_t prev_ip, dhcp_reply_t *lease)
{
    uint32_t old_ip = ms_ip_get_ip();
    dhcp_bufs_t *b;
    dhcp_reply_t r;
    int ret;

    b = AllocSysMemory(ALLOC_FIRST, sizeof(*b), NULL);
    if (b == NULL) {
        M_PRINTF("dhcp: out of memory\n");
        return -1;
    }
    memset(b, 0, sizeof(*b));

    SMAPGetMACAddress(g_mac);
    g_xid = ((uint32_t)g_mac[2] << 24) | ((uint32_t)g_mac[3] << 16) |
            ((uint32_t)g_mac[4] << 8) | g_mac[5];
    g_sock = udp_bind(DHCP_CLIENT_PORT, dhcp_rx, NULL);
    if (g_sock == NULL) {
        M_PRINTF("dhcp: no free UDP port slot\n");
        FreeSysMemory(b);
        return -1;
    }
    g_q_count = 0;
    g_b = b;

    ms_ip_set_ip(0);
    ret = dhcp_run(prev_ip, &r);
    if (ret == 0)
        ms_ip_set_ip(r.yiaddr);

    udp_unbind(g_sock);
    g_sock = NULL;
    /* dhcp_rx runs in the smap RX thread while it holds the adapter's TX
     * lock. Sending anything waits for that lock, so once this returns no
     * dhcp_rx is still running, and none can start with the port unbound.
     * The frame is a gratuitous ARP for the leased address. On failure our
     * address is still 0.0.0.0 here, so it claims nothing. */
    arp_announce();
    g_b = NULL;
    FreeSysMemory(b);

    if (ret != 0)
        ms_ip_set_ip(old_ip);

    if (ret != 0)
        return -1;

    print_ip("address", r.yiaddr);
    if (r.mask)
        print_ip("netmask", r.mask);
    if (r.router)
        print_ip("router ", r.router);
    print_ip("server ", r.server_id);
    M_PRINTF("dhcp: lease %u s (not renewed)\n", (unsigned)r.lease_s);
    if (r.lease_s != 0 && r.lease_s < DHCP_SHORT_LEASE_S)
        M_PRINTF("dhcp: WARNING: %u min lease is not renewed; for long sessions "
                 "reserve this address on the DHCP server or use a static ip=\n",
                 (unsigned)(r.lease_s / 60));
    if (lease)
        *lease = r;
    return 0;
}
