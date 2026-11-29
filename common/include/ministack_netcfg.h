/*
 * ministack's network configuration, as the EE reads it.
 *
 * ministack fills it at module start (static ip= or a DHCP lease). udpfs_ioman
 * returns it to the EE through devctl("udpfs:", UDPFS_DEVCTL_GET_NETCFG), so a
 * loader can pass a leased address on to the next ministack load (ip=a.b.c.d)
 * instead of running DHCP again after an IOP reboot.
 *
 * Shared by IOP and EE code: keep it to fixed-size types.
 * Addresses are host byte order (192.168.1.2 == 0xC0A80102).
 */
#ifndef MINISTACK_NETCFG_H
#define MINISTACK_NETCFG_H

#include <stdint.h>

#define MS_NETCFG_DHCP 0x1 /* ip was leased by DHCP; otherwise static or the default */

typedef struct
{
    uint32_t ip;
    uint32_t mask;    /* from the lease, 0 if unknown */
    uint32_t router;  /* from the lease, 0 if unknown */
    uint32_t server;  /* DHCP server, 0 if static */
    uint32_t lease_s; /* lease time granted, 0 if static */
    uint32_t flags;   /* MS_NETCFG_* */
} ms_netcfg_t;

/* devctl on "udpfs:" (udpfs_ioman): buf = ms_netcfg_t, buflen >= its size */
#define UDPFS_DEVCTL_GET_NETCFG 0x5501

#endif
