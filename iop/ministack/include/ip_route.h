#ifndef IP_ROUTE_H
#define IP_ROUTE_H

#include <stdint.h>

/**
 * The address to resolve with ARP to reach dst: dst itself when it is on our
 * subnet (or broadcast), otherwise the router. Addresses in host byte order.
 *
 * mask == 0 or gw == 0 means no route is configured: every destination is
 * treated as on-link, which is what ministack did before it had routing.
 */
static inline uint32_t ip_next_hop(uint32_t dst, uint32_t ip, uint32_t mask, uint32_t gw)
{
    if (dst == 0xFFFFFFFF || mask == 0 || gw == 0)
        return dst;
    if (((dst ^ ip) & mask) == 0)
        return dst;
    return gw;
}

#endif
