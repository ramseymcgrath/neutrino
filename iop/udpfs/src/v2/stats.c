/* NSTAT line formatter. See stats.h. */
#include "stats.h"

typedef struct
{
    char *p;
    uint32_t cap, n;
    int over;
} wr_t;

static void put_c(wr_t *w, char c)
{
    if (w->n + 1 > w->cap)
        w->over = 1;
    else
        w->p[w->n++] = c;
}

static void put_s(wr_t *w, const char *s)
{
    while (*s)
        put_c(w, *s++);
}

static void put_u(wr_t *w, uint32_t v)
{
    char t[10];
    int i = 0;
    do {
        t[i++] = (char)('0' + v % 10u);
        v /= 10u;
    } while (v);
    while (i)
        put_c(w, t[--i]);
}

static void put_kv(wr_t *w, const char *k, uint32_t v)
{
    put_c(w, ' ');
    put_s(w, k);
    put_c(w, '=');
    put_u(w, v);
}

/* Terminator + commit: a line that overflowed leaves an empty string. */
static int finish(wr_t *w, char *buf, uint32_t len)
{
    put_c(w, '\n');
    if (w->over || w->n > NSTAT_MAX_LINE) {
        if (len)
            buf[0] = '\0';
        return 0;
    }
    if (w->n < len)
        buf[w->n] = '\0';
    return (int)w->n;
}

int stats_format(char *buf, uint32_t len, const nstat_t *s)
{
    wr_t w;
    w.p = buf;
    w.cap = len;
    w.n = 0;
    w.over = 0;
    put_s(&w, "NSTAT");
    put_kv(&w, "up", s->up_s);
    put_kv(&w, "rd", s->rd);
    put_kv(&w, "rdkb", s->rd_kb);
    put_kv(&w, "hit", s->hit);
    put_kv(&w, "miss", s->miss);
    put_kv(&w, "pf", s->pf);
    put_kv(&w, "retx", s->retx);
    put_kv(&w, "sack", s->sack);
    put_kv(&w, "to", s->to);
    put_kv(&w, "reconn", s->reconn);
    put_kv(&w, "srtt", s->srtt_ms);
    put_kv(&w, "stallmax", s->stallmax_ms);
    put_kv(&w, "ring", s->ring_kb);
    put_kv(&w, "ringsz", s->ringsz_kb);
    put_kv(&w, "mem", s->mem_kb);
    put_kv(&w, "pl", s->pl);
    put_kv(&w, "sum", s->sum);
    put_kv(&w, "sumbad", s->sumbad);
    put_kv(&w, "raoff", s->raoff);
    put_kv(&w, "rxovr", s->rxovr);
    put_kv(&w, "rxerr", s->rxerr);
    put_kv(&w, "rxq", s->rxq);
    return finish(&w, buf, len);
}

int stats_format_event(char *buf, uint32_t len, const char *name, uint32_t a, uint32_t b)
{
    wr_t w;
    w.p = buf;
    w.cap = len;
    w.n = 0;
    w.over = 0;
    put_s(&w, "udprdma: ");
    put_s(&w, name);
    put_kv(&w, "n", a);
    put_kv(&w, "lost", b);
    return finish(&w, buf, len);
}

void stats_up_start(stats_up_t *u, uint32_t now_us)
{
    if (u->set)
        return;
    u->set = 1;
    u->last_us = now_us;
    u->rem_us = 0;
    u->secs = 0;
}

uint32_t stats_up_tick(stats_up_t *u, uint32_t now_us)
{
    uint32_t d;
    if (!u->set)
        return 0;
    d = now_us - u->last_us; /* modulo 2^32: wrap-safe */
    u->last_us = now_us;
    u->secs += d / 1000000u;
    u->rem_us += d % 1000000u;
    if (u->rem_us >= 1000000u) {
        u->rem_us -= 1000000u;
        u->secs++;
    }
    return u->secs;
}
