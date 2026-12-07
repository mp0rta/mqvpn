// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#undef NDEBUG
#include "mgmt_events.h"
#include "cmp_error.h"
#include "cmp_proto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failed = 0;

#define CHECK(cond)                                                         \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            g_failed++;                                                     \
        }                                                                   \
    } while (0)

static mgmt_line_t g_line;
static int g_ec;

/* events.list with the given params JSON ("" = none); NULL if no reply. */
static yyjson_doc *
list(mgmt_core_t *core, const char *params)
{
    char req[512];
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    snprintf(req, sizeof(req),
             "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"events.list\"%s%s}",
             *params ? ",\"params\":" : "", params);
    free(g_line.buf);
    memset(&g_line, 0, sizeof(g_line));
    g_ec = 0;
    if (mgmt_dispatch_line(core, &conn, req, strlen(req), &g_line, &g_ec) != 0)
        return NULL;
    return yyjson_read(g_line.buf, g_line.len, YYJSON_READ_NOFLAG);
}

static yyjson_val *
result_of(yyjson_doc *d)
{
    return yyjson_obj_get(yyjson_doc_get_root(d), "result");
}

static yyjson_val *
events_of(yyjson_doc *d)
{
    return yyjson_obj_get(result_of(d), "events");
}

static uint64_t
seq_at(yyjson_val *evs, size_t i)
{
    return yyjson_get_uint(yyjson_obj_get(yyjson_arr_get(evs, i), "sequence"));
}

static uint64_t
num(yyjson_doc *d, const char *k)
{
    return yyjson_get_uint(yyjson_obj_get(result_of(d), k));
}

static void
emit_n(mgmt_events_t *ev, int n)
{
    for (int i = 0; i < n; i++)
        mgmt_events_emit(ev, 1761219245000ULL + (uint64_t)i, MGMT_SEV_INFO, "test.event",
                         "m", NULL, NULL);
}

static void
test_emit_assigns_increasing_sequence(void)
{
    puts("test_emit_assigns_increasing_sequence");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    yyjson_mut_doc *md = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *data = yyjson_mut_obj(md);
    yyjson_mut_obj_add_str(md, data, "k", "v");
    CHECK(mgmt_events_emit(ev, 1761219245421ULL, MGMT_SEV_INFO, "a.b", "one", md, data) ==
          1);
    CHECK(mgmt_events_emit(ev, 1761219246000ULL, MGMT_SEV_WARNING, "a.c", "two", NULL,
                           NULL) == 2);
    CHECK(mgmt_events_emit(ev, 1761219247000ULL, MGMT_SEV_ERROR, "a.d", "three", NULL,
                           NULL) == 3);
    yyjson_mut_doc_free(md);

    yyjson_doc *d = list(&core, "{}");
    CHECK(d != NULL);
    if (d) {
        yyjson_val *evs = events_of(d);
        CHECK(yyjson_arr_size(evs) == 3);
        char ts[32];
        const char *sev[] = {"info", "warning", "error"};
        uint64_t ms[] = {1761219245421ULL, 1761219246000ULL, 1761219247000ULL};
        for (size_t i = 0; i < 3 && i < yyjson_arr_size(evs); i++) {
            yyjson_val *e = yyjson_arr_get(evs, i);
            mgmt_fmt_utc_ms(ms[i], ts, sizeof(ts));
            CHECK(seq_at(evs, i) == i + 1);
            CHECK(strcmp(yyjson_get_str(yyjson_obj_get(e, "timestamp")), ts) == 0);
            CHECK(strcmp(yyjson_get_str(yyjson_obj_get(e, "severity")), sev[i]) == 0);
        }
        yyjson_val *d0 = yyjson_obj_get(yyjson_arr_get(evs, 0), "data");
        CHECK(strcmp(yyjson_get_str(yyjson_obj_get(d0, "k")), "v") == 0);
        yyjson_val *d1 = yyjson_obj_get(yyjson_arr_get(evs, 1), "data");
        CHECK(yyjson_is_obj(d1) && yyjson_obj_size(d1) == 0);
        CHECK(num(d, "oldest_sequence") == 1);
        CHECK(num(d, "latest_sequence") == 3);
        yyjson_doc_free(d);
    }
    mgmt_events_free(ev);
}

static void
test_list_since_and_limit(void)
{
    puts("test_list_since_and_limit");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    emit_n(ev, 250);
    struct {
        const char *p;
        size_t n;
        uint64_t first;
    } cases[] = {{"{}", 100, 1},
                 {"{\"since\":100}", 100, 101},
                 {"{\"since\":200,\"limit\":10}", 10, 201},
                 {"{\"since\":250}", 0, 0},
                 {"{\"since\":18446744073709551615}", 0, 0}};
    for (size_t i = 0; i < 5; i++) {
        yyjson_doc *d = list(&core, cases[i].p);
        CHECK(d != NULL);
        if (!d) continue;
        yyjson_val *evs = events_of(d);
        CHECK(yyjson_arr_size(evs) == cases[i].n);
        if (cases[i].n && yyjson_arr_size(evs) == cases[i].n) {
            CHECK(seq_at(evs, 0) == cases[i].first);
            CHECK(seq_at(evs, cases[i].n - 1) == cases[i].first + cases[i].n - 1);
        }
        CHECK(num(d, "latest_sequence") == 250);
        yyjson_doc_free(d);
    }
    mgmt_events_free(ev);
}

static void
test_ring_wraps(void)
{
    puts("test_ring_wraps");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    emit_n(ev, 1030);
    uint64_t since = 0, total = 0, expect = 7;
    for (;;) {
        char p[64];
        snprintf(p, sizeof(p), "{\"since\":%llu}", (unsigned long long)since);
        yyjson_doc *d = list(&core, p);
        CHECK(d != NULL);
        if (!d) break;
        yyjson_val *evs = events_of(d);
        CHECK(num(d, "oldest_sequence") == 7);
        size_t n = yyjson_arr_size(evs);
        for (size_t i = 0; i < n; i++)
            CHECK(seq_at(evs, i) == expect++);
        total += n;
        if (n) since = seq_at(evs, n - 1);
        yyjson_doc_free(d);
        if (!n) break;
    }
    CHECK(total == MGMT_EVENTS_RING);
    mgmt_events_free(ev);
}

static void
test_list_fits_response_limit(void)
{
    puts("test_list_fits_response_limit");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    char big[1024];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    for (int i = 0; i < MGMT_EVENTS_RING; i++) {
        yyjson_mut_doc *md = yyjson_mut_doc_new(NULL);
        yyjson_mut_val *o = yyjson_mut_obj(md);
        mgmt_add_str(md, o, "interface", big);
        CHECK(mgmt_events_emit(ev, 1761219245000ULL, MGMT_SEV_INFO, "path.active", "m",
                               md, o) != 0);
        yyjson_mut_doc_free(md);
    }
    yyjson_doc *d = list(&core, "{}");
    CHECK(d != NULL);
    if (d) {
        CHECK(g_ec == 0);
        CHECK(g_line.len <= CMP_MAX_RESPONSE_LINE);
        CHECK(yyjson_arr_size(events_of(d)) == 100);
        yyjson_doc_free(d);
    }
    mgmt_events_free(ev);
}

static void
test_type_filter(void)
{
    puts("test_type_filter");
    CHECK(mgmt_event_type_matches("*", "anything") == 1);
    CHECK(mgmt_event_type_matches("path.*", "path.active") == 1);
    CHECK(mgmt_event_type_matches("path.*", "pathx.a") == 0);
    CHECK(mgmt_event_type_matches("path.*", "path") == 0);
    CHECK(mgmt_event_type_matches("path.active", "path.active") == 1);
    CHECK(mgmt_event_type_matches("path.act", "path.active") == 0);
    CHECK(mgmt_event_type_matches("", "anything") == 0);

    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    for (int i = 0; i < 6; i++)
        mgmt_events_emit(ev, 0, MGMT_SEV_INFO,
                         i % 2 ? "path.active" : "session.connected", "m", NULL, NULL);
    yyjson_doc *d = list(&core, "{\"types\":[\"session.*\"]}");
    CHECK(d != NULL);
    if (d) {
        yyjson_val *evs = events_of(d);
        CHECK(yyjson_arr_size(evs) == 3);
        for (size_t i = 0; i < yyjson_arr_size(evs); i++)
            CHECK(strcmp(yyjson_get_str(yyjson_obj_get(yyjson_arr_get(evs, i), "type")),
                         "session.connected") == 0);
        yyjson_doc_free(d);
    }
    d = list(&core, "{\"types\":[\"session.*\"],\"limit\":2}");
    CHECK(d != NULL);
    if (d) {
        CHECK(yyjson_arr_size(events_of(d)) == 2);
        yyjson_doc_free(d);
    }
    mgmt_events_free(ev);
}

static void
test_bad_params(void)
{
    puts("test_bad_params");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    const char *bad[] = {
        "{\"since\":-1}",
        "{\"since\":\"1\"}",
        "{\"limit\":0}",
        "{\"limit\":101}",
        "{\"types\":\"a\"}",
        "{\"types\":[1]}",
        "{\"types\":[\"\"]}",
        ("{\"types\":[\"a\",\"b\",\"c\",\"d\",\"e\",\"f\",\"g\",\"h\",\"i\",\"j\",\"k\","
         "\"l\",\"m\",\"n\",\"o\",\"p\",\"q\"]}"),
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        yyjson_doc *d = list(&core, bad[i]);
        CHECK(d != NULL);
        if (!d) continue;
        CHECK(g_ec == CMP_E_INVALID_PARAMS);
        if (g_ec != CMP_E_INVALID_PARAMS) fprintf(stderr, "  case %s\n", bad[i]);
        yyjson_doc_free(d);
    }
    mgmt_events_free(ev);
}

static void
test_no_ring(void)
{
    puts("test_no_ring");
    mgmt_core_t core = {.endpoint_version = "t"};
    yyjson_doc *d = list(&core, "{}");
    CHECK(d != NULL);
    CHECK(g_ec == CMP_E_UNAVAILABLE);
    yyjson_doc_free(d);
}

static void
test_invalid_utf8_data(void)
{
    puts("test_invalid_utf8_data");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    yyjson_mut_doc *md = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *o = yyjson_mut_obj(md);
    mgmt_add_str(md, o, "interface", "wl\xff\xfe");
    CHECK(mgmt_events_emit(ev, 0, MGMT_SEV_INFO, "path.active", "m", md, o) == 1);
    yyjson_mut_doc_free(md);
    CHECK(mgmt_events_emit(ev, 0, MGMT_SEV_INFO, "path.active", "bad\xff", NULL, NULL) ==
          0);

    yyjson_doc *d = list(&core, "{}");
    CHECK(d != NULL);
    if (d) {
        CHECK(yyjson_arr_size(events_of(d)) == 1);
        yyjson_val *data = yyjson_obj_get(yyjson_arr_get(events_of(d), 0), "data");
        CHECK(strcmp(yyjson_get_str(yyjson_obj_get(data, "interface")), "") == 0);
        CHECK(num(d, "latest_sequence") == 1);
        yyjson_doc_free(d);
    }
    mgmt_events_free(ev);
}

static void
test_capability(void)
{
    puts("test_capability");
    mgmt_core_t core = {.endpoint_version = "t"};
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 0};
    const char *hello = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.hello\","
                        "\"params\":{\"cmp_versions\":[\"1.0\"]}}";
    mgmt_line_t out = {0};
    int ec = 0;
    CHECK(mgmt_dispatch_line(&core, &conn, hello, strlen(hello), &out, &ec) == 0);
    yyjson_doc *d = yyjson_read(out.buf, out.len, YYJSON_READ_NOFLAG);
    CHECK(d != NULL);
    if (d) {
        yyjson_val *caps = yyjson_obj_get(result_of(d), "capabilities");
        int found = 0;
        size_t i, max;
        yyjson_val *v;
        yyjson_arr_foreach(caps, i, max, v) found |=
            strcmp(yyjson_get_str(v), "events") == 0;
        CHECK(found);
        yyjson_doc_free(d);
    }
    free(out.buf);
}

static void
wake_cb(void *arg)
{
    (*(int *)arg)++;
}

/* Run one request on conn; returns the parsed reply (caller frees) or NULL. */
static yyjson_doc *
call(mgmt_core_t *core, mgmt_conn_state_t *conn, const char *method, const char *params)
{
    char req[512];
    snprintf(req, sizeof(req),
             "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"%s\",\"params\":%s}", method,
             params);
    free(g_line.buf);
    memset(&g_line, 0, sizeof(g_line));
    g_ec = 0;
    if (mgmt_dispatch_line(core, conn, req, strlen(req), &g_line, &g_ec) != 0)
        return NULL;
    return yyjson_read(g_line.buf, g_line.len, YYJSON_READ_NOFLAG);
}

static uint64_t
subscribe(mgmt_core_t *core, mgmt_conn_state_t *conn, const char *params)
{
    yyjson_doc *d = call(core, conn, "events.subscribe", params);
    uint64_t id = d ? yyjson_get_uint(yyjson_obj_get(result_of(d), "stream_id")) : 0;
    yyjson_doc_free(d);
    return id;
}

static mgmt_conn_state_t
new_conn(int *wakes)
{
    mgmt_conn_state_t c = {
        .role = MGMT_ROLE_ADMIN, .handshake_done = 1, .wake = wake_cb, .wake_arg = wakes};
    return c;
}

/* Pop one line; returns the parsed line (caller frees) or NULL when nothing queued. */
static yyjson_doc *
pop(mgmt_conn_state_t *conn, size_t *len)
{
    mgmt_line_t l = {0};
    if (!mgmt_stream_pop(conn, &l)) return NULL;
    if (len) *len = l.len;
    CHECK(l.len > 0 && l.buf[l.len - 1] == '\n');
    yyjson_doc *d = yyjson_read(l.buf, l.len, YYJSON_READ_NOFLAG);
    free(l.buf);
    return d;
}

static uint64_t
pop_seq(mgmt_conn_state_t *conn)
{
    yyjson_doc *d = pop(conn, NULL);
    if (!d) return 0;
    yyjson_val *r = yyjson_doc_get_root(d);
    CHECK(strcmp(yyjson_get_str(yyjson_obj_get(r, "method")), "events.notify") == 0);
    uint64_t s = yyjson_get_uint(
        yyjson_obj_get(yyjson_obj_get(yyjson_obj_get(r, "params"), "event"), "sequence"));
    yyjson_doc_free(d);
    return s;
}

static void
test_subscribe_then_notify(void)
{
    puts("test_subscribe_then_notify");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    int wakes = 0;
    mgmt_conn_state_t conn = new_conn(&wakes);
    uint64_t sid = subscribe(&core, &conn, "{}");
    CHECK(sid == 1);
    CHECK(wakes == 0);
    emit_n(ev, 1);
    CHECK(wakes == 1);
    yyjson_doc *n = pop(&conn, NULL);
    CHECK(n != NULL);
    if (n) {
        yyjson_val *r = yyjson_doc_get_root(n);
        CHECK(yyjson_obj_get(r, "id") == NULL);
        CHECK(strcmp(yyjson_get_str(yyjson_obj_get(r, "method")), "events.notify") == 0);
        yyjson_val *p = yyjson_obj_get(r, "params");
        CHECK(yyjson_get_uint(yyjson_obj_get(p, "stream_id")) == sid);
        yyjson_doc *l = list(&core, "{}");
        CHECK(l != NULL);
        if (l) {
            size_t a, b;
            char *x = yyjson_val_write(yyjson_obj_get(p, "event"), 0, &a);
            char *y = yyjson_val_write(yyjson_arr_get(events_of(l), 0), 0, &b);
            CHECK(x && y && a == b && memcmp(x, y, a) == 0);
            free(x);
            free(y);
            yyjson_doc_free(l);
        }
        yyjson_doc_free(n);
    }
    CHECK(pop(&conn, NULL) == NULL);
    mgmt_conn_closed(&core, &conn);
    mgmt_events_free(ev);
}

static void
test_filter(void)
{
    puts("test_filter");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    int wakes = 0;
    mgmt_conn_state_t conn = new_conn(&wakes);
    CHECK(subscribe(&core, &conn, "{\"types\":[\"path.*\"]}") != 0);
    mgmt_events_emit(ev, 1, MGMT_SEV_INFO, "session.connected", "m", NULL, NULL);
    CHECK(wakes == 0);
    mgmt_events_emit(ev, 2, MGMT_SEV_INFO, "path.active", "m", NULL, NULL);
    CHECK(wakes == 1);
    CHECK(pop_seq(&conn) == 2);
    CHECK(pop_seq(&conn) == 0);
    mgmt_conn_closed(&core, &conn);
    mgmt_events_free(ev);
}

static void
test_since_replays(void)
{
    puts("test_since_replays");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    emit_n(ev, 5);
    int wakes = 0;
    mgmt_conn_state_t conn = new_conn(&wakes);
    CHECK(subscribe(&core, &conn, "{\"since\":2}") != 0);
    CHECK(wakes == 0);
    CHECK(pop_seq(&conn) == 3);
    CHECK(pop_seq(&conn) == 4);
    CHECK(pop_seq(&conn) == 5);
    CHECK(pop_seq(&conn) == 0);
    mgmt_conn_closed(&core, &conn);

    mgmt_conn_state_t c2 = new_conn(&wakes);
    CHECK(subscribe(&core, &c2, "{}") != 0);
    CHECK(pop_seq(&c2) == 0);
    mgmt_conn_closed(&core, &c2);
    mgmt_events_free(ev);
}

static void
test_overflow_counts(void)
{
    puts("test_overflow_counts");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    int wakes = 0;
    mgmt_conn_state_t conn = new_conn(&wakes);
    CHECK(subscribe(&core, &conn, "{}") != 0);
    emit_n(ev, 300);
    CHECK(wakes == 256);
    yyjson_doc *o = pop(&conn, NULL);
    CHECK(o != NULL);
    if (o) {
        yyjson_val *r = yyjson_doc_get_root(o);
        CHECK(strcmp(yyjson_get_str(yyjson_obj_get(r, "method")), "stream.overflow") ==
              0);
        yyjson_val *p = yyjson_obj_get(r, "params");
        CHECK(yyjson_get_uint(yyjson_obj_get(p, "dropped_events")) == 44);
        CHECK(yyjson_get_uint(yyjson_obj_get(p, "stream_id")) == 1);
        CHECK(yyjson_obj_get(r, "id") == NULL);
        yyjson_doc_free(o);
    }
    for (uint64_t s = 1; s <= 256; s++)
        CHECK(pop_seq(&conn) == s);
    CHECK(pop_seq(&conn) == 0);
    emit_n(ev, 1);
    CHECK(pop_seq(&conn) == 301);
    CHECK(pop_seq(&conn) == 0);
    mgmt_conn_closed(&core, &conn);
    mgmt_events_free(ev);
}

static void
test_replay_overflow_full_ring(void)
{
    puts("test_replay_overflow_full_ring");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    emit_n(ev, 1024);
    int wakes = 0;
    mgmt_conn_state_t conn = new_conn(&wakes);
    CHECK(subscribe(&core, &conn, "{\"since\":0}") != 0);
    yyjson_doc *o = pop(&conn, NULL);
    CHECK(o != NULL);
    if (o) {
        yyjson_val *r = yyjson_doc_get_root(o);
        CHECK(strcmp(yyjson_get_str(yyjson_obj_get(r, "method")), "stream.overflow") ==
              0);
        CHECK(yyjson_get_uint(
                  yyjson_obj_get(yyjson_obj_get(r, "params"), "dropped_events")) == 768);
        yyjson_doc_free(o);
    }
    for (uint64_t s = 1; s <= 256; s++)
        CHECK(pop_seq(&conn) == s);
    CHECK(pop_seq(&conn) == 0);
    mgmt_conn_closed(&core, &conn);
    mgmt_events_free(ev);
}

static void
test_overflow_bytes(void)
{
    puts("test_overflow_bytes");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    int wakes = 0;
    mgmt_conn_state_t conn = new_conn(&wakes);
    CHECK(subscribe(&core, &conn, "{}") != 0);
    char big[1024];
    memset(big, 'a', 1023);
    big[1023] = '\0';
    yyjson_mut_doc *md = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *data = yyjson_mut_obj(md);
    yyjson_mut_obj_add_str(md, data, "interface", big);
    for (int i = 0; i < 256; i++)
        mgmt_events_emit(ev, 1, MGMT_SEV_INFO, "path.active", "m", md, data);
    yyjson_mut_doc_free(md);

    size_t total = 0, n = 0, len = 0, dropped = 0;
    yyjson_doc *d;
    while ((d = pop(&conn, &len)) != NULL) {
        yyjson_val *r = yyjson_doc_get_root(d);
        if (strcmp(yyjson_get_str(yyjson_obj_get(r, "method")), "stream.overflow") == 0)
            dropped = yyjson_get_uint(
                yyjson_obj_get(yyjson_obj_get(r, "params"), "dropped_events"));
        else {
            total += len;
            n++;
        }
        yyjson_doc_free(d);
    }
    CHECK(total <= CMP_MAX_RESPONSE_LINE);
    CHECK(n < 256 && n > 0);
    CHECK(dropped == 256 - n);
    mgmt_conn_closed(&core, &conn);
    mgmt_events_free(ev);
}

static void
test_second_subscribe_is_busy(void)
{
    puts("test_second_subscribe_is_busy");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    int wakes = 0;
    mgmt_conn_state_t conn = new_conn(&wakes);
    CHECK(subscribe(&core, &conn, "{}") == 1);
    yyjson_doc *d = call(&core, &conn, "events.subscribe", "{}");
    CHECK(d != NULL && g_ec == CMP_E_BUSY);
    yyjson_doc_free(d);
    emit_n(ev, 1);
    CHECK(pop_seq(&conn) == 1);
    mgmt_conn_closed(&core, &conn);
    mgmt_events_free(ev);
}

static void
test_cancel(void)
{
    puts("test_cancel");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    int wakes = 0;
    mgmt_conn_state_t conn = new_conn(&wakes);
    uint64_t sid = subscribe(&core, &conn, "{}");
    yyjson_doc *d = call(&core, &conn, "stream.cancel", "{\"stream_id\":99}");
    CHECK(d != NULL && g_ec == CMP_E_INVALID_PARAMS);
    yyjson_doc_free(d);
    d = call(&core, &conn, "stream.cancel", "{}");
    CHECK(d != NULL && g_ec == CMP_E_INVALID_PARAMS);
    yyjson_doc_free(d);
    emit_n(ev, 2);
    d = call(&core, &conn, "stream.cancel", "{\"stream_id\":1}");
    CHECK(d != NULL && g_ec == 0 && conn.stream == NULL);
    yyjson_doc_free(d);
    wakes = 0;
    emit_n(ev, 1);
    CHECK(wakes == 0);
    CHECK(pop_seq(&conn) == 0);
    uint64_t sid2 = subscribe(&core, &conn, "{}");
    CHECK(sid2 != 0 && sid2 != sid);
    mgmt_conn_closed(&core, &conn);
    mgmt_events_free(ev);
}

static void
test_conn_closed_releases(void)
{
    puts("test_conn_closed_releases");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    int wakes = 0;
    mgmt_conn_state_t conn = new_conn(&wakes);
    mgmt_conn_state_t idle = new_conn(&wakes);
    mgmt_conn_closed(&core, &idle);
    CHECK(subscribe(&core, &conn, "{}") != 0);
    emit_n(ev, 3);
    mgmt_conn_closed(&core, &conn);
    CHECK(conn.stream == NULL);
    wakes = 0;
    emit_n(ev, 1);
    CHECK(wakes == 0);
    mgmt_events_free(ev);
}

static void
test_two_subscribers(void)
{
    puts("test_two_subscribers");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    int w1 = 0, w2 = 0;
    mgmt_conn_state_t a = new_conn(&w1), b = new_conn(&w2);
    uint64_t ia = subscribe(&core, &a, "{}"), ib = subscribe(&core, &b, "{}");
    CHECK(ia != 0 && ib != 0 && ia != ib);
    emit_n(ev, 1);
    CHECK(w1 == 1 && w2 == 1);
    yyjson_doc *da = pop(&a, NULL), *db = pop(&b, NULL);
    CHECK(da && db);
    if (da && db) {
        size_t la, lb;
        char *x = yyjson_val_write(
            yyjson_obj_get(yyjson_obj_get(yyjson_doc_get_root(da), "params"), "event"), 0,
            &la);
        char *y = yyjson_val_write(
            yyjson_obj_get(yyjson_obj_get(yyjson_doc_get_root(db), "params"), "event"), 0,
            &lb);
        CHECK(x && y && la == lb && memcmp(x, y, la) == 0);
        free(x);
        free(y);
    }
    yyjson_doc_free(da);
    yyjson_doc_free(db);
    mgmt_conn_closed(&core, &a);
    emit_n(ev, 1);
    CHECK(pop_seq(&b) == 2);
    mgmt_conn_closed(&core, &b);
    mgmt_events_free(ev);
}

static void
test_events_free_leaves_conn_alone(void)
{
    puts("test_events_free_leaves_conn_alone");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    mgmt_conn_state_t *conn = malloc(sizeof(*conn));
    *conn = (mgmt_conn_state_t){.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    CHECK(subscribe(&core, conn, "{}") != 0);
    emit_n(ev, 2);
    free(conn); /* the documented order was broken: the stream outlives its conn */
    mgmt_events_free(ev);
}

static void
test_record_carries_generation(void)
{
    puts("test_record_carries_generation");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    emit_n(ev, 1);
    mgmt_events_set_generation(ev, 3);
    emit_n(ev, 1);
    mgmt_events_set_generation(NULL, 9);
    yyjson_doc *d = list(&core, "{}");
    CHECK(d != NULL);
    if (d) {
        yyjson_val *evs = events_of(d);
        CHECK(yyjson_arr_size(evs) == 2);
        yyjson_val *e0 = yyjson_arr_get(evs, 0), *e1 = yyjson_arr_get(evs, 1);
        CHECK(yyjson_is_uint(yyjson_obj_get(e0, "session_generation")));
        CHECK(yyjson_get_uint(yyjson_obj_get(e0, "session_generation")) == 0);
        CHECK(yyjson_get_uint(yyjson_obj_get(e1, "session_generation")) == 3);
        CHECK(yyjson_obj_get(yyjson_obj_get(e1, "data"), "session_generation") == NULL);
        yyjson_doc_free(d);
    }
    mgmt_events_free(ev);
}

static void
test_notification_carries_generation(void)
{
    puts("test_notification_carries_generation");
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    int wakes = 0;
    mgmt_conn_state_t conn = new_conn(&wakes);
    CHECK(subscribe(&core, &conn, "{}") != 0);
    mgmt_events_set_generation(ev, 5);
    emit_n(ev, 1);
    yyjson_doc *n = pop(&conn, NULL);
    CHECK(n != NULL);
    if (n) {
        yyjson_val *e =
            yyjson_obj_get(yyjson_obj_get(yyjson_doc_get_root(n), "params"), "event");
        CHECK(yyjson_get_uint(yyjson_obj_get(e, "session_generation")) == 5);
        yyjson_doc_free(n);
    }
    mgmt_conn_closed(&core, &conn);
    mgmt_events_free(ev);
}

int
main(void)
{
    test_emit_assigns_increasing_sequence();
    test_list_since_and_limit();
    test_ring_wraps();
    test_list_fits_response_limit();
    test_type_filter();
    test_bad_params();
    test_no_ring();
    test_invalid_utf8_data();
    test_capability();
    test_subscribe_then_notify();
    test_filter();
    test_since_replays();
    test_overflow_counts();
    test_replay_overflow_full_ring();
    test_overflow_bytes();
    test_second_subscribe_is_busy();
    test_cancel();
    test_conn_closed_releases();
    test_two_subscribers();
    test_events_free_leaves_conn_alone();
    test_record_carries_generation();
    test_notification_carries_generation();
    free(g_line.buf);
    if (g_failed) {
        fprintf(stderr, "%d check(s) failed\n", g_failed);
        return 1;
    }
    puts("ALL PASSED");
    return 0;
}
