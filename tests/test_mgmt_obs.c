// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#undef NDEBUG
#include "mgmt_obs.h"
#include "mgmt_dispatch.h"
#include "mgmt_events.h"

#include <stddef.h>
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

static void
to_established(mgmt_obs_t *o, mqvpn_client_state_t from, uint64_t now)
{
    mgmt_obs_on_state(o, from, MQVPN_STATE_ESTABLISHED, now, now);
}

static mqvpn_tunnel_info_t
info_with_scheduler(void)
{
    mqvpn_tunnel_info_t i;
    memset(&i, 0, sizeof(i));
    i.struct_size = sizeof(i);
    i.has_server_scheduler = 1;
    i.server_scheduler = MQVPN_SCHED_WLB;
    return i;
}

static void
test_first_connect(void)
{
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    mgmt_obs_on_state(&o, MQVPN_STATE_IDLE, MQVPN_STATE_CONNECTING, 500, 500);
    to_established(&o, MQVPN_STATE_CONNECTING, 1000);
    CHECK(o.s.connected_mono_ms == 1000);
    CHECK(o.s.reconnect_count == 0);
    CHECK(o.s.established_once == 1);
}

static void
test_reconnect_cycle(void)
{
    mgmt_obs_t o;
    mqvpn_tunnel_info_t ti = info_with_scheduler();
    memset(&o, 0, sizeof(o));
    to_established(&o, MQVPN_STATE_CONNECTING, 1000);
    mgmt_obs_on_tunnel_info(&o, &ti);
    CHECK(o.s.has_server_scheduler == 1 && o.s.server_scheduler == MQVPN_SCHED_WLB);

    mgmt_obs_on_state(&o, MQVPN_STATE_ESTABLISHED, MQVPN_STATE_RECONNECTING, 2000, 2000);
    CHECK(o.s.has_server_scheduler == 0);
    mgmt_obs_on_closed(&o, MQVPN_ERR_CLOSED);
    mgmt_obs_on_reconnect_scheduled(&o, 5, 2000, 2000);
    CHECK(o.s.connected_mono_ms == 0);
    CHECK(o.s.last_error_code == 1012);
    CHECK(o.s.next_retry_mono_ms == 7000);

    mgmt_obs_on_state(&o, MQVPN_STATE_RECONNECTING, MQVPN_STATE_CONNECTING, 7000, 7000);
    CHECK(o.s.next_retry_mono_ms == 0);
    CHECK(o.s.last_error_code == 1012);

    to_established(&o, MQVPN_STATE_CONNECTING, 8000);
    CHECK(o.s.reconnect_count == 1);
    CHECK(o.s.last_error_code == 0);
    CHECK(o.s.connected_mono_ms == 8000);
}

static void
test_failed_retries_do_not_count(void)
{
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    for (int i = 0; i < 3; i++) {
        mgmt_obs_on_state(&o, MQVPN_STATE_RECONNECTING, MQVPN_STATE_CONNECTING, 100, 100);
        mgmt_obs_on_state(&o, MQVPN_STATE_CONNECTING, MQVPN_STATE_RECONNECTING, 200, 200);
    }
    CHECK(o.s.reconnect_count == 0);
    CHECK(o.s.established_once == 0);
}

static void
test_closed_ok_ignored(void)
{
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    mgmt_obs_on_closed(&o, MQVPN_ERR_CLOSED);
    mgmt_obs_on_closed(&o, MQVPN_OK);
    CHECK(o.s.last_error_code == 1012);
}

static void
test_session_reset_clears_session_fields(void)
{
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_obs_t o;
    mqvpn_tunnel_info_t ti = info_with_scheduler();
    memset(&o, 0, sizeof(o));
    o.started_mono_ms = 42;
    o.events = ev;
    to_established(&o, MQVPN_STATE_CONNECTING, 1000);
    mgmt_obs_on_tunnel_info(&o, &ti);
    mgmt_obs_on_state(&o, MQVPN_STATE_ESTABLISHED, MQVPN_STATE_RECONNECTING, 2000, 2000);
    mgmt_obs_on_closed(&o, MQVPN_ERR_CLOSED);
    mgmt_obs_on_reconnect_scheduled(&o, 5, 2000, 2000);
    to_established(&o, MQVPN_STATE_CONNECTING, 8000);
    mgmt_obs_on_tunnel_info(&o, &ti);
    mgmt_obs_on_closed(&o, MQVPN_ERR_TLS);
    CHECK(o.s.reconnect_count == 1);

    mgmt_obs_session_reset(&o);
    mgmt_obs_session_t zero;
    memset(&zero, 0, sizeof(zero));
    CHECK(memcmp(&o.s, &zero, sizeof(zero)) == 0);
    CHECK(o.s.last_error_msg[0] == '\0');
    CHECK(o.started_mono_ms == 42 && o.events == ev);

    to_established(&o, MQVPN_STATE_CONNECTING, 9000);
    CHECK(o.s.reconnect_count == 0 && o.s.established_once == 1);
    mgmt_events_free(ev);
}

static void
test_on_closed_maps_at_record_time(void)
{
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    mgmt_obs_on_closed(&o, MQVPN_ERR_TLS);
    CHECK(o.s.last_error_code == 1006);
    CHECK(strcmp(o.s.last_error_msg, mqvpn_error_string(MQVPN_ERR_TLS)) == 0);
    mgmt_obs_on_closed(&o, MQVPN_OK);
    CHECK(o.s.last_error_code == 1006);
    CHECK(strcmp(o.s.last_error_msg, mqvpn_error_string(MQVPN_ERR_TLS)) == 0);
}

static void
test_error_map(void)
{
    CHECK(mgmt_error_from_mqvpn(MQVPN_ERR_TLS) == 1006);
    CHECK(mgmt_error_from_mqvpn(MQVPN_ERR_AUTH) == 1007);
    CHECK(mgmt_error_from_mqvpn(MQVPN_ERR_TIMEOUT) == 1004);
    CHECK(mgmt_error_from_mqvpn(MQVPN_ERR_CLOSED) == 1012);
    CHECK(mgmt_error_from_mqvpn(MQVPN_ERR_PROTOCOL) == 1013);
    CHECK(mgmt_error_from_mqvpn(MQVPN_ERR_ENGINE) == 1014);
    CHECK(mgmt_error_from_mqvpn(MQVPN_ERR_NO_MEMORY) == 1014);
}

static void
test_tunnel_info_old_struct(void)
{
    mgmt_obs_t o;
    mqvpn_tunnel_info_t ti = info_with_scheduler();
    memset(&o, 0, sizeof(o));
    o.s.has_server_scheduler = 1;
    ti.struct_size = offsetof(mqvpn_tunnel_info_t, has_server_scheduler);
    mgmt_obs_on_tunnel_info(&o, &ti);
    CHECK(o.s.has_server_scheduler == 0);
}

static void
test_now_ms_is_epoch(void)
{
    CHECK(mgmt_obs_now_ms() > 1700000000000ULL);
}

static void
test_mono_ms_counts(void)
{
    uint64_t a = mgmt_obs_mono_ms(), b = mgmt_obs_mono_ms();
    CHECK(a > 0 && b >= a && b - a < 1000);
}

/* Wall and monotonic "now" are sampled separately and truncated to ms: the
 * reported instants must not flip between reads, and must follow a real step
 * of the wall clock once. */
/* the first read of a new value is exact; later ones jitter by +-1 ms (mod 2^64) */
static const uint64_t JIT[3] = {0, (uint64_t)-1, 1};

static void
check_instants(mgmt_obs_t *o, uint64_t mono_now, uint64_t wall_now,
               uint64_t want_connected, uint64_t want_retry)
{
    mgmt_obs_times_t t;
    for (int i = 0; i < 6; i++) {
        mgmt_obs_times(o, mono_now, wall_now + JIT[i % 3], &t);
        CHECK(t.connected_at_ms == want_connected);
        CHECK(t.next_retry_at_ms == want_retry);
        CHECK(t.session_uptime_ms == (want_connected ? 10000 : 0));
        CHECK(t.process_uptime_ms == 110000);
    }
}

static void
test_instants_stable_and_follow_steps(void)
{
    const uint64_t W = 1761219245000ULL, M = 500000000ULL;
    const uint64_t HOUR = 3600000ULL, YEARS10 = 315360000000ULL;
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    o.started_mono_ms = M - 100000;
    mgmt_obs_on_state(&o, MQVPN_STATE_CONNECTING, MQVPN_STATE_ESTABLISHED, M, W);
    /* 10 s later */
    check_instants(&o, M + 10000, W + 10000, W, 0);
    check_instants(&o, M + 10000, W + 10000 + YEARS10, W + YEARS10, 0); /* +10 years */
    check_instants(&o, M + 10000, W + 10000 + YEARS10, W + YEARS10, 0); /* stays */
    check_instants(&o, M + 10000, W + 10000 - HOUR, W - HOUR, 0);       /* -1 hour */

    mgmt_obs_on_state(&o, MQVPN_STATE_ESTABLISHED, MQVPN_STATE_RECONNECTING, M + 20000,
                      W + 20000 - HOUR);
    mgmt_obs_on_reconnect_scheduled(&o, 5, M + 20000, W + 20000 - HOUR);
    mgmt_obs_times_t t;
    for (int i = 0; i < 6; i++) { /* 1 s into the 5 s wait */
        mgmt_obs_times(&o, M + 21000, W + 21000 - HOUR + JIT[i % 3], &t);
        CHECK(t.connected_at_ms == 0 && t.session_uptime_ms == 0);
        CHECK(t.next_retry_at_ms == W + 25000 - HOUR);
    }
    for (int i = 0; i < 3; i++) { /* wall clock +10 years during the wait */
        mgmt_obs_times(&o, M + 21000, W + 21000 - HOUR + YEARS10 + (uint64_t)i % 2, &t);
        CHECK(t.next_retry_at_ms == W + 25000 - HOUR + YEARS10);
    }
}

/* Read the whole ring through events.list; caller frees the doc. */
static yyjson_doc *
read_events(mgmt_events_t *ev, yyjson_val **evs)
{
    static mgmt_line_t line;
    mgmt_core_t core = {.endpoint_version = "t", .events = ev};
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    const char *req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"events.list\"}";
    int ec = 0;
    free(line.buf);
    memset(&line, 0, sizeof(line));
    *evs = NULL;
    if (mgmt_dispatch_line(&core, &conn, req, strlen(req), &line, &ec) != 0) return NULL;
    yyjson_doc *d = yyjson_read(line.buf, line.len, YYJSON_READ_NOFLAG);
    if (d)
        *evs = yyjson_obj_get(yyjson_obj_get(yyjson_doc_get_root(d), "result"), "events");
    return d;
}

static const char *
str_of(yyjson_val *o, const char *k)
{
    return yyjson_get_str(yyjson_obj_get(o, k));
}

static void
test_state_events(void)
{
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    o.events = ev;
    mgmt_obs_on_state(&o, MQVPN_STATE_IDLE, MQVPN_STATE_CONNECTING, 1, 1000);
    mgmt_obs_on_state(&o, MQVPN_STATE_CONNECTING, MQVPN_STATE_AUTHENTICATING, 2, 1000);
    mgmt_obs_on_state(&o, MQVPN_STATE_AUTHENTICATING, MQVPN_STATE_TUNNEL_READY, 3, 1000);
    mgmt_obs_on_state(&o, MQVPN_STATE_TUNNEL_READY, MQVPN_STATE_ESTABLISHED, 4, 1000);
    yyjson_val *evs;
    yyjson_doc *d = read_events(ev, &evs);
    CHECK(d && yyjson_arr_size(evs) == 4);
    static const char *const type[] = {"session.connecting", "session.authenticating",
                                       "session.tunnel_ready", "session.connected"};
    static const char *const prev[] = {"starting", "connecting", "authenticating",
                                       "tunnel_ready"};
    for (size_t i = 0; d && i < 4 && i < yyjson_arr_size(evs); i++) {
        yyjson_val *e = yyjson_arr_get(evs, i);
        yyjson_val *data = yyjson_obj_get(e, "data");
        CHECK(strcmp(str_of(e, "type"), type[i]) == 0);
        CHECK(strcmp(str_of(e, "severity"), "info") == 0);
        CHECK(strcmp(str_of(data, "state"), type[i] + 8) == 0);
        CHECK(strcmp(str_of(data, "previous_state"), prev[i]) == 0);
        CHECK(yyjson_obj_get(data, "last_error") == NULL);
    }
    yyjson_doc_free(d);
    mgmt_events_free(ev);
}

static void
test_reconnecting_carries_last_error(void)
{
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    o.events = ev;
    mgmt_obs_on_closed(&o, MQVPN_ERR_CLOSED);
    mgmt_obs_on_state(&o, MQVPN_STATE_ESTABLISHED, MQVPN_STATE_RECONNECTING, 10, 20000);
    mgmt_obs_on_reconnect_scheduled(&o, 5, 10, 20000);
    yyjson_val *evs;
    yyjson_doc *d = read_events(ev, &evs);
    CHECK(d && yyjson_arr_size(evs) == 2);
    if (d && yyjson_arr_size(evs) == 2) {
        yyjson_val *e = yyjson_arr_get(evs, 0);
        yyjson_val *le = yyjson_obj_get(yyjson_obj_get(e, "data"), "last_error");
        CHECK(strcmp(str_of(e, "type"), "session.reconnecting") == 0);
        CHECK(strcmp(str_of(e, "severity"), "warning") == 0);
        CHECK(yyjson_get_sint(yyjson_obj_get(le, "code")) == 1012);
        CHECK(strcmp(str_of(le, "message"), mqvpn_error_string(MQVPN_ERR_CLOSED)) == 0);
        e = yyjson_arr_get(evs, 1);
        yyjson_val *data = yyjson_obj_get(e, "data");
        char ts[32];
        mgmt_fmt_utc_ms(20000 + 5000, ts, sizeof(ts));
        CHECK(strcmp(str_of(e, "type"), "session.reconnect_scheduled") == 0);
        CHECK(strcmp(str_of(e, "severity"), "info") == 0);
        CHECK(yyjson_get_uint(yyjson_obj_get(data, "delay_seconds")) == 5);
        CHECK(strcmp(str_of(data, "next_retry_at"), ts) == 0);
    }
    yyjson_doc_free(d);
    mgmt_events_free(ev);
}

static void
test_closed_severity(void)
{
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    o.events = ev;
    mgmt_obs_on_state(&o, MQVPN_STATE_CONNECTING, MQVPN_STATE_CLOSED, 1, 1000);
    mgmt_obs_on_closed(&o, MQVPN_ERR_AUTH);
    mgmt_obs_on_state(&o, MQVPN_STATE_CONNECTING, MQVPN_STATE_CLOSED, 2, 1000);
    yyjson_val *evs;
    yyjson_doc *d = read_events(ev, &evs);
    CHECK(d && yyjson_arr_size(evs) == 2);
    if (d && yyjson_arr_size(evs) == 2) {
        yyjson_val *e = yyjson_arr_get(evs, 0);
        CHECK(strcmp(str_of(e, "type"), "session.closed") == 0);
        CHECK(strcmp(str_of(e, "severity"), "info") == 0);
        yyjson_val *le = yyjson_obj_get(yyjson_obj_get(e, "data"), "last_error");
        CHECK(le && yyjson_is_null(le));
        e = yyjson_arr_get(evs, 1);
        CHECK(strcmp(str_of(e, "severity"), "error") == 0);
        le = yyjson_obj_get(yyjson_obj_get(e, "data"), "last_error");
        CHECK(yyjson_get_sint(yyjson_obj_get(le, "code")) == 1007);
    }
    yyjson_doc_free(d);
    mgmt_events_free(ev);
}

static void
test_clear_error_makes_closed_info(void)
{
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    o.events = ev;
    mgmt_obs_on_closed(&o, MQVPN_ERR_AUTH);
    mgmt_obs_clear_error(&o);
    CHECK(o.s.last_error_code == 0 && o.s.last_error_msg[0] == '\0');
    mgmt_obs_on_state(&o, MQVPN_STATE_ESTABLISHED, MQVPN_STATE_CLOSED, 1, 1000);
    yyjson_val *evs;
    yyjson_doc *d = read_events(ev, &evs);
    CHECK(d && yyjson_arr_size(evs) == 1);
    if (d && yyjson_arr_size(evs) == 1) {
        yyjson_val *e = yyjson_arr_get(evs, 0);
        CHECK(strcmp(str_of(e, "type"), "session.closed") == 0);
        CHECK(strcmp(str_of(e, "severity"), "info") == 0);
        yyjson_val *le = yyjson_obj_get(yyjson_obj_get(e, "data"), "last_error");
        CHECK(le && yyjson_is_null(le));
    }
    yyjson_doc_free(d);
    mgmt_events_free(ev);
}

static void
test_start_failed_sets_error_and_event(void)
{
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    o.events = ev;
    mgmt_obs_on_start_failed(&o, 1005, "could not resolve the server address", 1, 3000);
    CHECK(o.s.last_error_code == 1005);
    CHECK(strcmp(o.s.last_error_msg, "could not resolve the server address") == 0);
    yyjson_val *evs;
    yyjson_doc *d = read_events(ev, &evs);
    size_t n = d ? yyjson_arr_size(evs) : 0;
    CHECK(n == 1);
    if (n >= 1) {
        yyjson_val *e = yyjson_arr_get(evs, n - 1);
        yyjson_val *data = yyjson_obj_get(e, "data");
        yyjson_val *le = yyjson_obj_get(data, "last_error");
        CHECK(strcmp(str_of(e, "type"), "session.closed") == 0);
        CHECK(strcmp(str_of(e, "severity"), "error") == 0);
        CHECK(strcmp(str_of(data, "state"), "closed") == 0);
        CHECK(strcmp(str_of(data, "previous_state"), "closed") == 0);
        CHECK(yyjson_get_sint(yyjson_obj_get(le, "code")) == 1005);
        CHECK(strcmp(str_of(le, "message"), "could not resolve the server address") == 0);
    }
    yyjson_doc_free(d);

    /* emit_event == 0: the error is kept, no event */
    mgmt_obs_session_reset(&o);
    mgmt_obs_on_start_failed(&o, 1003, "tunnel setup failed", 0, 4000);
    CHECK(o.s.last_error_code == 1003);
    d = read_events(ev, &evs);
    CHECK(d && yyjson_arr_size(evs) == 1);
    yyjson_doc_free(d);
    mgmt_events_free(ev);
}

static void
test_start_failed_keeps_first_error(void)
{
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    mgmt_obs_on_closed(&o, MQVPN_ERR_TLS);
    mgmt_obs_on_start_failed(&o, 1014, "engine failed", 1, 1000); /* no ring: no event */
    CHECK(o.s.last_error_code == 1006);
    CHECK(strcmp(o.s.last_error_msg, mqvpn_error_string(MQVPN_ERR_TLS)) == 0);
}

static void
test_path_events(void)
{
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    o.events = ev;
    mgmt_obs_on_path_event(&o, 3, MQVPN_PATH_ACTIVE, 1, "wlan0", NULL, 1000);
    mgmt_obs_on_path_event(&o, 3, MQVPN_PATH_DEGRADED, 1, "wlan0", NULL, 1000);
    mgmt_obs_on_path_event(&o, 3, MQVPN_PATH_CLOSED, 1, "wlan0", NULL, 1000);
    mgmt_obs_on_path_event(&o, 4, MQVPN_PATH_ACTIVE, 1,
                           "bad\xff"
                           "name",
                           NULL, 1000);
    mgmt_obs_on_path_event(&o, 5, MQVPN_PATH_ACTIVE, 1, NULL, NULL, 1000);
    yyjson_val *evs;
    yyjson_doc *d = read_events(ev, &evs);
    CHECK(d && yyjson_arr_size(evs) == 5);
    if (d && yyjson_arr_size(evs) == 5) {
        static const char *const type[] = {"path.active", "path.degraded", "path.closed"};
        static const char *const sev[] = {"info", "warning", "warning"};
        for (size_t i = 0; i < 3; i++) {
            yyjson_val *e = yyjson_arr_get(evs, i);
            yyjson_val *data = yyjson_obj_get(e, "data");
            CHECK(strcmp(str_of(e, "type"), type[i]) == 0);
            CHECK(strcmp(str_of(e, "severity"), sev[i]) == 0);
            CHECK(yyjson_obj_size(data) == 3);
            CHECK(yyjson_get_uint(yyjson_obj_get(data, "handle")) == 3);
            CHECK(strcmp(str_of(data, "interface"), "wlan0") == 0);
            CHECK(strcmp(str_of(data, "state"), type[i] + 5) == 0);
        }
        CHECK(strcmp(str_of(yyjson_obj_get(yyjson_arr_get(evs, 3), "data"), "interface"),
                     "") == 0);
        CHECK(strcmp(str_of(yyjson_obj_get(yyjson_arr_get(evs, 4), "data"), "interface"),
                     "") == 0);
    }
    yyjson_doc_free(d);
    mgmt_events_free(ev);
}

/* data.last_error is there only for an error with a code. */
static void
test_path_event_last_error(void)
{
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    o.events = ev;
    const mgmt_path_error_t err = {1004, "no answer from the server on this path"};
    const mgmt_path_error_t none = {0, ""};
    mgmt_obs_on_path_event(&o, 3, MQVPN_PATH_PENDING, 1, "wlan0", &err, 1000);
    mgmt_obs_on_path_event(&o, 3, MQVPN_PATH_PENDING, 1, "wlan0", &none, 1000);
    mgmt_obs_on_path_event(&o, 3, MQVPN_PATH_ACTIVE, 1, "wlan0", NULL, 1000);
    yyjson_val *evs;
    yyjson_doc *d = read_events(ev, &evs);
    CHECK(d && yyjson_arr_size(evs) == 3);
    if (d && yyjson_arr_size(evs) == 3) {
        yyjson_val *d0 = yyjson_obj_get(yyjson_arr_get(evs, 0), "data");
        yyjson_val *le = yyjson_obj_get(d0, "last_error");
        CHECK(yyjson_obj_size(d0) == 4);
        CHECK(yyjson_is_obj(le) && yyjson_obj_size(le) == 2);
        CHECK(yyjson_get_sint(yyjson_obj_get(le, "code")) == 1004);
        CHECK(yyjson_equals_str(yyjson_obj_get(le, "message"),
                                "no answer from the server on this path"));
        CHECK(strcmp(str_of(yyjson_arr_get(evs, 0), "type"), "path.adding") == 0);
        for (size_t i = 1; i < 3; i++) {
            yyjson_val *data = yyjson_obj_get(yyjson_arr_get(evs, i), "data");
            CHECK(yyjson_obj_size(data) == 3);
            CHECK(yyjson_obj_get(data, "last_error") == NULL);
        }
    }
    yyjson_doc_free(d);
    mgmt_events_free(ev);
}

/* A failed attempt's report (no state change) does not say the state changed;
 * a change says so, with or without an error. The reason stays in
 * data.last_error: a consumer shows it after the message. */
static void
test_path_event_message(void)
{
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    o.events = ev;
    const mgmt_path_error_t err = {1004, "no answer from the server on this path"};
    mgmt_obs_on_path_event(&o, 3, MQVPN_PATH_PENDING, 0, "wlan0", &err, 1000);
    mgmt_obs_on_path_event(&o, 3, MQVPN_PATH_PENDING, 1, "wlan0", &err, 1000);
    mgmt_obs_on_path_event(&o, 3, MQVPN_PATH_CLOSED, 1, "wlan0", &err, 1000);
    mgmt_obs_on_path_event(&o, 3, MQVPN_PATH_ACTIVE, 1, "wlan0", NULL, 1000);
    static const char *const want[] = {
        "Path did not come up", "Path state changed to adding",
        "Path state changed to closed", "Path state changed to active"};
    yyjson_val *evs;
    yyjson_doc *d = read_events(ev, &evs);
    CHECK(d && yyjson_arr_size(evs) == 4);
    if (d && yyjson_arr_size(evs) == 4) {
        for (size_t i = 0; i < 4; i++)
            CHECK(strcmp(str_of(yyjson_arr_get(evs, i), "message"), want[i]) == 0);
        yyjson_val *e0 = yyjson_arr_get(evs, 0);
        CHECK(strcmp(str_of(e0, "type"), "path.adding") == 0);
        CHECK(strcmp(str_of(e0, "severity"), "info") == 0);
        CHECK(yyjson_obj_get(yyjson_obj_get(e0, "data"), "last_error") != NULL);
    }
    yyjson_doc_free(d);
    mgmt_events_free(ev);
}

static void
test_no_ring(void)
{
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    mgmt_obs_on_state(&o, MQVPN_STATE_IDLE, MQVPN_STATE_CONNECTING, 1, 1000);
    mgmt_obs_on_state(&o, MQVPN_STATE_CONNECTING, MQVPN_STATE_ESTABLISHED, 2, 1000);
    mgmt_obs_on_closed(&o, MQVPN_ERR_CLOSED);
    mgmt_obs_on_state(&o, MQVPN_STATE_ESTABLISHED, MQVPN_STATE_RECONNECTING, 3, 1000);
    mgmt_obs_on_reconnect_scheduled(&o, 5, 3, 1000);
    mgmt_obs_on_path_event(&o, 1, MQVPN_PATH_ACTIVE, 1, "eth0", NULL, 1000);
    mgmt_obs_on_state(&o, MQVPN_STATE_RECONNECTING, MQVPN_STATE_ESTABLISHED, 4, 1000);
    CHECK(o.s.reconnect_count == 1);
    CHECK(o.s.next_retry_wall_ms == 0);
}

static void
test_redundant_events(void)
{
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    o.events = ev;
    mgmt_obs_on_redundant(&o, 1, 1000);
    CHECK(o.s.redundant_paused == 1);
    mgmt_obs_on_redundant(&o, 1, 1000); /* same value: no event */
    mgmt_obs_on_redundant(&o, 0, 2000);
    CHECK(o.s.redundant_paused == 0);
    mgmt_obs_on_redundant(&o, 0, 2000);
    yyjson_val *evs;
    yyjson_doc *d = read_events(ev, &evs);
    CHECK(d && yyjson_arr_size(evs) == 2);
    if (d && yyjson_arr_size(evs) == 2) {
        yyjson_val *e0 = yyjson_arr_get(evs, 0), *e1 = yyjson_arr_get(evs, 1);
        CHECK(strcmp(str_of(e0, "type"), "multipath.redundant_paused") == 0);
        CHECK(strcmp(str_of(e0, "severity"), "warning") == 0);
        CHECK(yyjson_obj_size(yyjson_obj_get(e0, "data")) == 0);
        CHECK(strcmp(str_of(e1, "type"), "multipath.redundant_resumed") == 0);
        CHECK(strcmp(str_of(e1, "severity"), "info") == 0);
        CHECK(yyjson_obj_size(yyjson_obj_get(e1, "data")) == 0);
    }
    yyjson_doc_free(d);
    mgmt_events_free(ev);
}

/* leaving and entering ESTABLISHED clear the pause without an event: the next
 * connection starts copying and must not inherit the old value */
static void
test_redundant_reset_on_state(void)
{
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    o.events = ev;
    to_established(&o, MQVPN_STATE_TUNNEL_READY, 1);
    mgmt_obs_on_redundant(&o, 1, 1000);
    mgmt_obs_on_state(&o, MQVPN_STATE_ESTABLISHED, MQVPN_STATE_RECONNECTING, 2, 1000);
    CHECK(o.s.redundant_paused == 0);
    /* a stale report while the next connection is set up */
    mgmt_obs_on_redundant(&o, 1, 1000);
    to_established(&o, MQVPN_STATE_TUNNEL_READY, 3);
    CHECK(o.s.redundant_paused == 0);
    /* a transition that does not touch ESTABLISHED keeps it */
    mgmt_obs_on_redundant(&o, 1, 1000);
    mgmt_obs_on_state(&o, MQVPN_STATE_ESTABLISHED, MQVPN_STATE_ESTABLISHED, 4, 1000);
    CHECK(o.s.redundant_paused == 1);
    yyjson_val *evs;
    yyjson_doc *d = read_events(ev, &evs);
    size_t n_red = 0;
    for (size_t i = 0; d && i < yyjson_arr_size(evs); i++)
        if (strncmp(str_of(yyjson_arr_get(evs, i), "type"), "multipath.", 10) == 0)
            n_red++;
    CHECK(n_red == 3); /* the three reports; the resets add none */
    yyjson_doc_free(d);
    mgmt_events_free(ev);

    mgmt_obs_session_reset(&o);
    CHECK(o.s.redundant_paused == 0);
}

/* the generation belongs to the process: a session reset keeps it, and it
 * stamps the events the obs records */
static void
test_generation_survives_reset_and_stamps_events(void)
{
    mgmt_events_t *ev = mgmt_events_new();
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    o.events = ev;
    mgmt_obs_set_generation(&o, 2);
    mgmt_obs_session_reset(&o);
    CHECK(o.generation == 2);
    mgmt_obs_on_state(&o, MQVPN_STATE_IDLE, MQVPN_STATE_CONNECTING, 1, 1000);
    yyjson_val *evs;
    yyjson_doc *d = read_events(ev, &evs);
    CHECK(d && yyjson_arr_size(evs) == 1);
    if (d && yyjson_arr_size(evs) == 1)
        CHECK(yyjson_get_uint(
                  yyjson_obj_get(yyjson_arr_get(evs, 0), "session_generation")) == 2);
    yyjson_doc_free(d);
    mgmt_events_free(ev);

    mgmt_obs_t n;
    memset(&n, 0, sizeof(n));
    mgmt_obs_set_generation(&n, 3); /* no event log: only the value changes */
    CHECK(n.generation == 3);
}

int
main(void)
{
    test_first_connect();
    test_reconnect_cycle();
    test_failed_retries_do_not_count();
    test_closed_ok_ignored();
    test_tunnel_info_old_struct();
    test_now_ms_is_epoch();
    test_mono_ms_counts();
    test_instants_stable_and_follow_steps();
    test_state_events();
    test_reconnecting_carries_last_error();
    test_closed_severity();
    test_path_events();
    test_path_event_last_error();
    test_path_event_message();
    test_no_ring();
    test_session_reset_clears_session_fields();
    test_on_closed_maps_at_record_time();
    test_error_map();
    test_clear_error_makes_closed_info();
    test_start_failed_sets_error_and_event();
    test_start_failed_keeps_first_error();
    test_redundant_events();
    test_redundant_reset_on_state();
    test_generation_survives_reset_and_stamps_events();
    if (g_failed) {
        fprintf(stderr, "%d check(s) failed\n", g_failed);
        return 1;
    }
    puts("test_mgmt_obs: all passed");
    return 0;
}
