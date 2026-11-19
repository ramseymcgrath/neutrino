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
