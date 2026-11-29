#ifndef MSTACK_H
#define MSTACK_H

#include <irx.h>
#include "ministack_udp.h"
#include "ministack_netcfg.h"

/* Exported by ministack: how it got its address */
const ms_netcfg_t *ms_get_netcfg(void);

/* Import table — slot numbers match exports.tab */
/* 1.1: adds ms_get_netcfg (slot 7); importers of 1.1 refuse a 1.0 ministack */
#define mstack_IMPORTS_start DECLARE_IMPORT_TABLE(mstack, 1, 1)
#define mstack_IMPORTS_end   END_IMPORT_TABLE

#define I_udp_bind            DECLARE_IMPORT(4, udp_bind)
#define I_udp_packet_init     DECLARE_IMPORT(5, udp_packet_init)
#define I_udp_packet_send_ll  DECLARE_IMPORT(6, udp_packet_send_ll)
#define I_ms_get_netcfg       DECLARE_IMPORT(7, ms_get_netcfg)

#endif
