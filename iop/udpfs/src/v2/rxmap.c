/* Receive map; see rxmap.h. Mirrors udpfsd/udprdma2/rxmap.go. */
#include <string.h>
#include "rxmap.h"

#define SEQ_MASK 0x0FFF
#define WIN_MAX  1024

static int bit_get(const rxmap_t *m, uint16_t s)
{
    s &= WIN_MAX - 1;
    return (m->bits[s >> 5] >> (s & 31)) & 1;
}

static void bit_set(rxmap_t *m, uint16_t s)
{
    s &= WIN_MAX - 1;
    m->bits[s >> 5] |= 1u << (s & 31);
}

static void bit_clr(rxmap_t *m, uint16_t s)
{
    s &= WIN_MAX - 1;
    m->bits[s >> 5] &= ~(1u << (s & 31));
}

void rxmap_init(rxmap_t *m, uint16_t first_seq, uint16_t npkts_max)
{
    memset(m->bits, 0, sizeof(m->bits));
    m->base_seq = (uint16_t)(first_seq & SEQ_MASK);
    m->cum = (uint16_t)((first_seq - 1) & SEQ_MASK);
    m->npkts = (npkts_max == 0 || npkts_max > WIN_MAX) ? WIN_MAX : npkts_max;
    m->received = 0;
}

int rxmap_mark(rxmap_t *m, uint16_t seq)
{
    uint16_t d, n;
    seq &= SEQ_MASK;
    d = (uint16_t)((seq - m->cum) & SEQ_MASK);
    if (d == 0 || d >= 2048)
        return 0;
    if (d > m->npkts)
        return -1;
    if (bit_get(m, seq))
        return 0;
    bit_set(m, seq);
    m->received++;
    /* Advance cum over the in-order run. */
    for (n = (uint16_t)((m->cum + 1) & SEQ_MASK); bit_get(m, n); n = (uint16_t)((n + 1) & SEQ_MASK)) {
        bit_clr(m, n);
        m->received--;
        m->cum = n;
    }
    return 1;
}

void rxmap_ack(const rxmap_t *m, uint16_t *cum, uint32_t *sack_lo, uint32_t *sack_hi)
{
    uint32_t lo = 0, hi = 0, i;
    if (m->received != 0) {
        for (i = 0; i < 32; i++) {
            if (bit_get(m, (uint16_t)(m->cum + 1 + i)))
                lo |= 1u << i;
            if (bit_get(m, (uint16_t)(m->cum + 33 + i)))
                hi |= 1u << i;
        }
    }
    *cum = m->cum;
    *sack_lo = lo;
    *sack_hi = hi;
}
