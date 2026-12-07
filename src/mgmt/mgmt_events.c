// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "mgmt_events.h"

#include "cmp_error.h"

#include <stdlib.h>
#include <string.h>

#define LIST_LIMIT_MAX 100
#define LIST_TYPES_MAX 16

typedef struct {
    uint64_t sequence;
    char type[MGMT_EVENT_TYPE_MAX];
    char *json; /* the whole record, written once */
    size_t len;
} ev_entry_t;

typedef struct qline {
    struct qline *next;
    mgmt_line_t line;
} qline_t;

struct mgmt_stream {
    mgmt_stream_t *next; /* the log's list */
    mgmt_conn_state_t *conn;
    uint64_t id;
    char pat[LIST_TYPES_MAX][MGMT_EVENT_TYPE_MAX];
    size_t npat;
    qline_t *head, *tail;
    size_t count, bytes;
    uint64_t dropped;
};

struct mgmt_events {
    uint64_t latest; /* last sequence issued; sequence s lives in slot (s - 1) % RING */
    uint64_t next_stream_id;
    uint64_t generation;
    mgmt_stream_t *streams;
    ev_entry_t ring[MGMT_EVENTS_RING];
};

mgmt_events_t *
mgmt_events_new(void)
{
    return calloc(1, sizeof(mgmt_events_t));
}

static void
queue_clear(mgmt_stream_t *st)
{
    while (st->head) {
        qline_t *q = st->head;
        st->head = q->next;
        free(q->line.buf);
        free(q);
    }
    st->tail = NULL;
    st->count = st->bytes = 0;
}

/* Unlink st, free its queue and detach it from its connection. */
static void
stream_free(mgmt_events_t *ev, mgmt_stream_t *st)
{
    for (mgmt_stream_t **pp = &ev->streams; *pp; pp = &(*pp)->next)
        if (*pp == st) {
            *pp = st->next;
            break;
        }
    if (st->conn) st->conn->stream = NULL; /* NULL once the conn may be gone */
    queue_clear(st);
    free(st);
}

void
mgmt_events_free(mgmt_events_t *ev)
{
    if (!ev) return;
    while (ev->streams) {
        ev->streams->conn = NULL; /* the conn may already be freed */
        stream_free(ev, ev->streams);
    }
    for (size_t i = 0; i < MGMT_EVENTS_RING; i++)
        free(ev->ring[i].json);
    free(ev);
}

void
mgmt_events_set_generation(mgmt_events_t *ev, uint64_t g)
{
    if (ev) ev->generation = g;
}

static int stream_matches(const mgmt_stream_t *st, const char *type);
static int stream_enqueue(mgmt_stream_t *st, const ev_entry_t *e);

static const char *
sev_name(mgmt_severity_t s)
{
    return s == MGMT_SEV_ERROR ? "error" : s == MGMT_SEV_WARNING ? "warning" : "info";
}

uint64_t
mgmt_events_emit(mgmt_events_t *ev, uint64_t wall_ms, mgmt_severity_t sev,
                 const char *type, const char *message, yyjson_mut_doc *data_doc,
                 yyjson_mut_val *data)
{
    if (!ev) return 0;
    if (!type || !message || strlen(type) >= MGMT_EVENT_TYPE_MAX ||
        strlen(message) >= MGMT_EVENT_MSG_MAX || !mgmt_utf8_valid(type) ||
        !mgmt_utf8_valid(message))
        return 0;

    yyjson_mut_doc *d = yyjson_mut_doc_new(NULL);
    if (!d) return 0;
    uint64_t seq = ev->latest + 1;
    char ts[32];
    mgmt_fmt_utc_ms(wall_ms, ts, sizeof(ts));
    yyjson_mut_val *o = yyjson_mut_obj(d);
    yyjson_mut_val *dv =
        data && data_doc ? yyjson_mut_val_mut_copy(d, data) : yyjson_mut_obj(d);
    char *json = NULL;
    size_t len = 0;
    if (o && dv) {
        yyjson_mut_doc_set_root(d, o);
        if (yyjson_mut_obj_add_uint(d, o, "sequence", seq) &&
            yyjson_mut_obj_add_uint(d, o, "session_generation", ev->generation) &&
            yyjson_mut_obj_add_strcpy(d, o, "timestamp", ts) &&
            yyjson_mut_obj_add_str(d, o, "severity", sev_name(sev)) &&
            yyjson_mut_obj_add_strcpy(d, o, "type", type) &&
            yyjson_mut_obj_add_strcpy(d, o, "message", message) &&
            yyjson_mut_obj_add_val(d, o, "data", dv))
            json = yyjson_mut_write_opts(d, YYJSON_WRITE_NOFLAG, NULL, &len, NULL);
    }
    yyjson_mut_doc_free(d);
    if (!json) return 0;

    ev_entry_t *e = &ev->ring[(seq - 1) % MGMT_EVENTS_RING];
    free(e->json);
    e->sequence = seq;
    memcpy(e->type, type, strlen(type) + 1);
    e->json = json;
    e->len = len;
    ev->latest = seq;
    for (mgmt_stream_t *st = ev->streams, *nx; st; st = nx) {
        nx = st->next; /* wake may end the stream */
        if (stream_matches(st, e->type) && stream_enqueue(st, e) && st->conn &&
            st->conn->wake)
            st->conn->wake(st->conn->wake_arg);
    }
    return seq;
}

int
mgmt_event_type_matches(const char *pattern, const char *type)
{
    size_t n = strlen(pattern);
    if (n == 0) return 0;
    if (strcmp(pattern, "*") == 0) return 1;
    if (n >= 2 && pattern[n - 2] == '.' && pattern[n - 1] == '*')
        return strncmp(pattern, type, n - 1) == 0;
    return strcmp(pattern, type) == 0;
}

static uint64_t
oldest_sequence(const mgmt_events_t *ev)
{
    return ev->latest > MGMT_EVENTS_RING ? ev->latest - MGMT_EVENTS_RING + 1
                                         : (ev->latest ? 1 : 0);
}

/* First sequence still in the ring that is > since. since >= latest: nothing newer (and
 * since + 1 could wrap). */
static uint64_t
first_after(const mgmt_events_t *ev, uint64_t since)
{
    uint64_t oldest = oldest_sequence(ev);
    return since >= ev->latest ? ev->latest + 1 : since >= oldest ? since + 1 : oldest;
}

static int
stream_matches(const mgmt_stream_t *st, const char *type)
{
    if (st->npat == 0) return 1;
    for (size_t i = 0; i < st->npat; i++)
        if (mgmt_event_type_matches(st->pat[i], type)) return 1;
    return 0;
}

/* Queue one notification for e. 1 = queued; 0 = dropped (counted) or out of memory. */
static int
stream_enqueue(mgmt_stream_t *st, const ev_entry_t *e)
{
    /* the count cap needs no line, so a full queue drops before building one */
    if (st->count >= MGMT_STREAM_MAX_EVENTS) {
        st->dropped++;
        return 0;
    }
    qline_t *q = NULL;
    yyjson_mut_doc *d = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *p = d ? yyjson_mut_obj(d) : NULL;
    yyjson_mut_val *r = d ? yyjson_mut_rawncpy(d, e->json, e->len) : NULL;
    if (p && r && yyjson_mut_obj_add_uint(d, p, "stream_id", st->id) &&
        yyjson_mut_obj_add_val(d, p, "event", r))
        q = calloc(1, sizeof(*q));
    /* the size check needs the written line, so write first and drop if over the cap */
    if (q && mgmt_rpc_notification_line(d, "events.notify", p, &q->line) != 0) {
        free(q);
        q = NULL;
    }
    yyjson_mut_doc_free(d);
    if (!q) {
        st->dropped++;
        return 0;
    }
    if (st->bytes + q->line.len > MGMT_STREAM_MAX_BYTES) {
        free(q->line.buf);
        free(q);
        st->dropped++;
        return 0;
    }
    if (st->tail)
        st->tail->next = q;
    else
        st->head = q;
    st->tail = q;
    st->count++;
    st->bytes += q->line.len;
    return 1;
}

/* types: absent = no filter; else 1..16 strings of 1..TYPE_MAX-1 bytes. */
static int
parse_types(mgmt_call_t *c, const char *pat[LIST_TYPES_MAX], size_t *n)
{
    yyjson_val *a = yyjson_obj_get(c->params, "types");
    *n = 0;
    if (!a) return 0;
    size_t cnt = yyjson_is_arr(a) ? yyjson_arr_size(a) : 0;
    int ok = cnt >= 1 && cnt <= LIST_TYPES_MAX;
    for (size_t i = 0; ok && i < cnt; i++) {
        yyjson_val *s = yyjson_arr_get(a, i);
        size_t l = yyjson_is_str(s) ? yyjson_get_len(s) : 0;
        ok = l >= 1 && l < MGMT_EVENT_TYPE_MAX && strlen(yyjson_get_str(s)) == l;
        if (ok) pat[i] = yyjson_get_str(s);
    }
    if (!ok) return mgmt_param_invalid(c, "types");
    *n = cnt;
    return 0;
}

int
mgmt_events_list(mgmt_call_t *c, yyjson_mut_val **result)
{
    mgmt_events_t *ev = c->core->events;
    if (!ev) return CMP_E_UNAVAILABLE;

    uint64_t since = 0;
    int64_t limit = LIST_LIMIT_MAX;
    const char *pat[LIST_TYPES_MAX];
    size_t npat;
    int rc = mgmt_param_u64(c, "since", 0, &since);
    if (!rc) rc = mgmt_param_i64(c, "limit", 0, &limit);
    if (!rc && (limit < 1 || limit > LIST_LIMIT_MAX)) rc = mgmt_param_invalid(c, "limit");
    if (!rc) rc = parse_types(c, pat, &npat);
    if (rc) return rc;

    yyjson_mut_doc *d = c->doc;
    yyjson_mut_val *o = yyjson_mut_obj(d), *arr = yyjson_mut_arr(d);
    if (!o || !arr) return CMP_E_INTERNAL_ERROR;
    uint64_t oldest = oldest_sequence(ev);
    uint64_t first = first_after(ev, since);
    int64_t out = 0;
    for (uint64_t s = first; ev->latest && s <= ev->latest && out < limit; s++) {
        const ev_entry_t *e = &ev->ring[(s - 1) % MGMT_EVENTS_RING];
        int hit = npat == 0;
        for (size_t i = 0; !hit && i < npat; i++)
            hit = mgmt_event_type_matches(pat[i], e->type);
        if (!hit) continue;
        yyjson_mut_val *r = yyjson_mut_rawncpy(d, e->json, e->len);
        if (!r || !yyjson_mut_arr_append(arr, r)) return CMP_E_INTERNAL_ERROR;
        out++;
    }
    if (!yyjson_mut_obj_add_val(d, o, "events", arr) ||
        !yyjson_mut_obj_add_uint(d, o, "oldest_sequence", oldest) ||
        !yyjson_mut_obj_add_uint(d, o, "latest_sequence", ev->latest))
        return CMP_E_INTERNAL_ERROR;
    *result = o;
    return 0;
}

int
mgmt_events_subscribe(mgmt_call_t *c, yyjson_mut_val **result)
{
    mgmt_events_t *ev = c->core->events;
    if (!ev) return CMP_E_UNAVAILABLE;

    uint64_t since = 0;
    const char *pat[LIST_TYPES_MAX];
    size_t npat;
    int has_since = yyjson_obj_get(c->params, "since") != NULL;
    int rc = mgmt_param_u64(c, "since", 0, &since);
    if (!rc) rc = parse_types(c, pat, &npat);
    if (rc) return rc;
    if (c->conn->stream) return CMP_E_BUSY;

    yyjson_mut_doc *d = c->doc;
    yyjson_mut_val *o = yyjson_mut_obj(d);
    mgmt_stream_t *st = calloc(1, sizeof(*st));
    if (!o || !st) {
        free(st);
        return CMP_E_INTERNAL_ERROR;
    }
    st->id = ++ev->next_stream_id;
    st->conn = c->conn;
    st->npat = npat;
    for (size_t i = 0; i < npat; i++)
        memcpy(st->pat[i], pat[i], strlen(pat[i]) + 1);
    if (!yyjson_mut_obj_add_uint(d, o, "stream_id", st->id) ||
        !yyjson_mut_obj_add_uint(d, o, "latest_sequence", ev->latest)) {
        free(st);
        return CMP_E_INTERNAL_ERROR;
    }
    /* No wake here: the reply is not written yet and must precede any notification. */
    if (has_since)
        for (uint64_t s = first_after(ev, since); ev->latest && s <= ev->latest; s++) {
            const ev_entry_t *e = &ev->ring[(s - 1) % MGMT_EVENTS_RING];
            if (stream_matches(st, e->type)) stream_enqueue(st, e);
        }
    st->next = ev->streams;
    ev->streams = st;
    c->conn->stream = st;
    *result = o;
    return 0;
}

int
mgmt_stream_cancel(mgmt_call_t *c, yyjson_mut_val **result)
{
    uint64_t id = 0;
    int rc = mgmt_param_u64(c, "stream_id", 1, &id);
    if (rc) return rc;
    mgmt_stream_t *st = c->conn->stream;
    if (!st || st->id != id) return mgmt_param_invalid(c, "stream_id");
    yyjson_mut_val *o = yyjson_mut_obj(c->doc);
    if (!o) return CMP_E_INTERNAL_ERROR;
    stream_free(c->core->events, st);
    *result = o;
    return 0;
}

int
mgmt_stream_pop(mgmt_conn_state_t *conn, mgmt_line_t *out)
{
    mgmt_stream_t *st = conn->stream;
    if (!st) return 0;
    if (st->dropped > 0) {
        yyjson_mut_doc *d = yyjson_mut_doc_new(NULL);
        yyjson_mut_val *p = d ? yyjson_mut_obj(d) : NULL;
        int ok = p && yyjson_mut_obj_add_uint(d, p, "stream_id", st->id) &&
                 yyjson_mut_obj_add_uint(d, p, "dropped_events", st->dropped) &&
                 mgmt_rpc_notification_line(d, "stream.overflow", p, out) == 0;
        yyjson_mut_doc_free(d);
        if (!ok) return 0; /* keep the count; the next pop tries again */
        st->dropped = 0;
        return 1;
    }
    qline_t *q = st->head;
    if (!q) return 0;
    st->head = q->next;
    if (!st->head) st->tail = NULL;
    st->count--;
    st->bytes -= q->line.len;
    *out = q->line;
    free(q);
    return 1;
}

void
mgmt_conn_closed(mgmt_core_t *core, mgmt_conn_state_t *conn)
{
    if (conn->stream && core->events) stream_free(core->events, conn->stream);
    conn->stream = NULL;
}
