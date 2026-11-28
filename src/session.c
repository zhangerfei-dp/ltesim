/*
 * session.c —— 见 session.h
 */

#include "session.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define SESSION_BUCKETS 1024

typedef struct entry_s {
    struct entry_s *next;
    ltesim_bearer_t b;
} entry_t;

static entry_t *g_bucket[SESSION_BUCKETS];
static size_t   g_count;
static uint32_t g_next_teid;

static size_t bucket_of(uint32_t teid)
{
    /* Knuth 乘法散列：TEID 往往是 (高位置标志 | 小整数)，直接取模会扎堆 */
    return (size_t)((teid * 2654435761u) >> 20) % SESSION_BUCKETS;
}

void ltesim_session_init(void)
{
    memset(g_bucket, 0, sizeof(g_bucket));
    g_count = 0;
    g_next_teid = 0;
}

void ltesim_session_fini(void)
{
    size_t i;

    for (i = 0; i < SESSION_BUCKETS; i++) {
        entry_t *e = g_bucket[i];
        while (e) {
            entry_t *next = e->next;
            free(e);
            e = next;
        }
        g_bucket[i] = NULL;
    }
    g_count = 0;
}

uint32_t ltesim_teid_alloc(void)
{
    uint32_t v;

    do {
        v = __atomic_add_fetch(&g_next_teid, 1, __ATOMIC_RELAXED);
    } while (v == 0);   /* 0 不是合法 TEID；计数器回绕时跳过 */

    return v;
}

int ltesim_session_add(const ltesim_bearer_t *b)
{
    size_t idx;
    entry_t *e;

    if (!b) {
        errno = EINVAL;
        return -1;
    }

    idx = bucket_of(b->teid);
    for (e = g_bucket[idx]; e; e = e->next) {
        if (e->b.teid == b->teid) {
            errno = EEXIST;
            return -1;
        }
    }

    e = malloc(sizeof(*e));
    if (!e) {
        errno = ENOMEM;
        return -1;
    }
    e->b = *b;
    e->next = g_bucket[idx];
    g_bucket[idx] = e;
    g_count++;

    return 0;
}

const ltesim_bearer_t *ltesim_session_get(uint32_t teid)
{
    const entry_t *e;

    for (e = g_bucket[bucket_of(teid)]; e; e = e->next) {
        if (e->b.teid == teid)
            return &e->b;
    }
    return NULL;
}

int ltesim_session_del(uint32_t teid, ltesim_bearer_t *out)
{
    size_t idx = bucket_of(teid);
    entry_t **pp;

    for (pp = &g_bucket[idx]; *pp; pp = &(*pp)->next) {
        entry_t *e = *pp;
        if (e->b.teid == teid) {
            *pp = e->next;
            if (out)
                *out = e->b;
            free(e);
            g_count--;
            return 0;
        }
    }

    errno = ENOENT;
    return -1;
}

size_t ltesim_session_count(void)
{
    return g_count;
}

void ltesim_session_foreach(void (*cb)(const ltesim_bearer_t *b, void *arg),
                            void *arg)
{
    size_t i;

    if (!cb)
        return;
    for (i = 0; i < SESSION_BUCKETS; i++) {
        const entry_t *e;
        for (e = g_bucket[i]; e; e = e->next)
            cb(&e->b, arg);
    }
}
