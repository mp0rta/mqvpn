// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#undef NDEBUG
#include "session_ctl.h"
#include "cmp_error.h"
#include "json_util.h"
#include "mgmt_dispatch.h"
#include "mgmt_events.h"

#include <stdint.h>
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

/* ---- fake platform: records every call in order ---- */

typedef struct fake fake_t;
typedef void (*hook_fn)(fake_t *f);

struct fake {
    char calls[64]; /* 'S' start, 'T' stop, 'C' request_close */
    int n;
    int session;
    session_start_result_t start_result;
    int stop_result;
    hook_fn on_stop, on_close;
    const mqvpn_client_cfg_t *started_cfg[8];
    char started_addr[8][64];
    int n_start;
    session_ctl_t *sc;
    mgmt_obs_t *obs;
};

static void
rec(fake_t *f, char c)
{
    if (f->n < (int)sizeof(f->calls) - 1) f->calls[f->n++] = c;
}

static int
count(const fake_t *f, char c)
{
    int k = 0;
    for (int i = 0; i < f->n; i++)
        k += f->calls[i] == c;
    return k;
}

static session_start_result_t
f_start(void *p, const mqvpn_client_cfg_t *cfg)
{
    fake_t *f = p;
    rec(f, 'S');
    f->session = 1;
    if (f->n_start < 8) {
        f->started_cfg[f->n_start] = cfg;
        snprintf(f->started_addr[f->n_start], 64, "%s", cfg->server_addr);
        f->n_start++;
    }
    return f->start_result;
}

static int
f_stop(void *p)
{
    fake_t *f = p;
    rec(f, 'T');
    if (f->on_stop) f->on_stop(f);
    if (f->stop_result == 0) f->session = 0; /* a failed cleanup leaves it */
    return f->stop_result;
}

static void
f_close(void *p)
{
    fake_t *f = p;
    rec(f, 'C');
    if (f->on_close) f->on_close(f);
}

static int
f_has(void *p)
{
    return ((fake_t *)p)->session;
}

static const session_ctl_ops_t OPS = {f_start, f_stop, f_close, f_has};

/* ---- fake config source: {"server":"x"} -> server_addr "x" ---- */

static int g_released;
static const mqvpn_client_cfg_t *g_last_released;

static int
src_from_json(const char *json, const mqvpn_client_cfg_t *startup,
              mqvpn_client_cfg_t **out, char *err, size_t errlen)
{
    (void)startup;
    yyjson_doc *d = yyjson_read(json, strlen(json), YYJSON_READ_NOFLAG);
    const char *s = yyjson_get_str(yyjson_obj_get(yyjson_doc_get_root(d), "server"));
    if (!s) {
        snprintf(err, errlen, "bad config");
        yyjson_doc_free(d);
        return -1;
    }
    mqvpn_client_cfg_t *c = calloc(1, sizeof(*c));
    char *a = malloc(strlen(s) + 1);
    if (!c || !a) {
        snprintf(err, errlen, "out of memory");
        free(c);
        free(a);
        yyjson_doc_free(d);
        return -1;
    }
    memcpy(a, s, strlen(s) + 1);
    c->server_addr = a;
    yyjson_doc_free(d);
    *out = c;
    return 0;
}

static void
src_release(mqvpn_client_cfg_t *cfg)
{
    g_released++;
    g_last_released = cfg;
    free((char *)cfg->server_addr);
    free(cfg);
}

static const mqvpn_client_cfg_source_t SRC = {src_from_json, src_release};

/* ---- fixture ---- */

typedef struct {
    fake_t f;
    mgmt_obs_t obs;
    mqvpn_client_cfg_t startup;
    session_ctl_t *sc;
    const mgmt_control_t *ctl;
} fx_t;

static void
fx_init(fx_t *x, int persistent)
{
    memset(x, 0, sizeof(*x));
    x->obs.events = mgmt_events_new();
    x->startup.server_addr = "startup.example";
    x->sc = session_ctl_new(NULL, &OPS, &x->f, &x->obs, &x->startup, &SRC, persistent);
    x->ctl = session_ctl_control(x->sc);
    x->f.sc = x->sc;
    x->f.obs = &x->obs;
    g_released = 0;
    g_last_released = NULL;
}

static void
fx_free(fx_t *x)
{
    session_ctl_free(x->sc);
    mgmt_events_free(x->obs.events);
}

static int
do_connect(fx_t *x, const char *json, uint64_t *g, char *err)
{
    char buf[256];
    uint64_t g_buf;
    if (!err) err = buf;
    if (!g) g = &g_buf;
    err[0] = '\0';
    return x->ctl->connect(x->ctl->ctx, json, g, err, 256);
}

static int
do_reconnect(fx_t *x, uint64_t *g)
{
    uint64_t g_buf;
    return x->ctl->reconnect(x->ctl->ctx, g ? g : &g_buf);
}

static int
pending(fx_t *x)
{
    return x->ctl->pending(x->ctl->ctx);
}

static void
flush(fx_t *x)
{
    x->ctl->flush(x->ctl->ctx);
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

static size_t
n_events(fx_t *x)
{
    yyjson_val *evs;
    yyjson_doc *d = read_events(x->obs.events, &evs);
    size_t n = yyjson_arr_size(evs);
    yyjson_doc_free(d);
    return n;
}

/* Copies a field of the last event (or of its data when in_data). */
static void
last_event_str(fx_t *x, int in_data, const char *key, char *out, size_t outlen)
{
    yyjson_val *evs;
    yyjson_doc *d = read_events(x->obs.events, &evs);
    size_t n = yyjson_arr_size(evs);
    yyjson_val *e = n ? yyjson_arr_get(evs, n - 1) : NULL;
    if (in_data) e = yyjson_obj_get(e, "data");
    const char *s = yyjson_get_str(yyjson_obj_get(e, key));
    snprintf(out, outlen, "%s", s ? s : "");
    yyjson_doc_free(d);
}

/* session_generation of the newest record of type (any type when NULL);
 * UINT64_MAX when there is none. */
static uint64_t
last_event_gen_of(fx_t *x, const char *type)
{
    yyjson_val *evs;
    yyjson_doc *d = read_events(x->obs.events, &evs);
    uint64_t g = UINT64_MAX;
    for (size_t i = yyjson_arr_size(evs); i-- > 0;) {
        yyjson_val *e = yyjson_arr_get(evs, i);
        if (type && !yyjson_equals_str(yyjson_obj_get(e, "type"), type)) continue;
        yyjson_val *v = yyjson_obj_get(e, "session_generation");
        if (yyjson_is_uint(v)) g = yyjson_get_uint(v);
        break;
    }
    yyjson_doc_free(d);
    return g;
}

static uint64_t
last_event_gen(fx_t *x)
{
    return last_event_gen_of(x, NULL);
}

#define JSON_A "{\"server\":\"a.example\"}"
#define JSON_B "{\"server\":\"b.example\"}"

/* ---- tests ---- */

static void
connect_then_flush_starts(void)
{
    fx_t x;
    fx_init(&x, 1);
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    CHECK(x.f.n == 0);
    flush(&x);
    CHECK(count(&x.f, 'S') == 1);
    CHECK(strcmp(x.f.started_addr[0], "a.example") == 0);
    fx_free(&x);
}

static void
connect_twice_is_active(void)
{
    fx_t x;
    fx_init(&x, 1);
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    CHECK(do_connect(&x, JSON_B, NULL, NULL) == CMP_E_SESSION_ACTIVE);
    flush(&x);
    CHECK(do_connect(&x, JSON_B, NULL, NULL) == CMP_E_SESSION_ACTIVE);
    CHECK(do_connect(&x, NULL, NULL, NULL) == CMP_E_SESSION_ACTIVE);
    CHECK(count(&x.f, 'S') == 1);
    fx_free(&x);
}

static void
connect_startup_without_server(void)
{
    fx_t x;
    char err[256];
    fx_init(&x, 1);
    x.startup.server_addr = "";
    CHECK(do_connect(&x, NULL, NULL, err) == CMP_E_CONFIG_INVALID);
    CHECK(strcmp(err, "no server address in the startup configuration") == 0);
    x.startup.server_addr = NULL;
    CHECK(do_connect(&x, NULL, NULL, err) == CMP_E_CONFIG_INVALID);
    flush(&x);
    CHECK(x.f.n == 0);
    fx_free(&x);
}

static void
connect_invalid_json(void)
{
    fx_t x;
    char err[256];
    fx_init(&x, 1);
    CHECK(do_connect(&x, "{}", NULL, err) == CMP_E_CONFIG_INVALID);
    CHECK(strcmp(err, "bad config") == 0);
    flush(&x);
    CHECK(x.f.n == 0 && x.f.session == 0);
    /* nothing was scheduled: a valid connect is still accepted */
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    fx_free(&x);
}

static void
ops_do_nothing_before_flush(void)
{
    fx_t x;
    fx_init(&x, 1);
    x.f.session = 1;
    size_t before = n_events(&x);
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    CHECK(do_reconnect(&x, NULL) == 0);
    CHECK(x.f.n == 0);
    CHECK(n_events(&x) == before);
    fx_free(&x);
}

static void
disconnect_idle_is_ok(void)
{
    fx_t x;
    fx_init(&x, 1);
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    flush(&x);
    CHECK(x.f.n == 0);
    fx_free(&x);
}

static void
disconnect_then_flush_stops(void)
{
    fx_t x;
    fx_init(&x, 1);
    x.f.session = 1;
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    flush(&x);
    CHECK(strcmp(x.f.calls, "CT") == 0);
    flush(&x);
    CHECK(strcmp(x.f.calls, "CT") == 0);
    fx_free(&x);
}

static void
disconnect_cancels_pending_start(void)
{
    fx_t x;
    fx_init(&x, 1);
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    flush(&x);
    CHECK(count(&x.f, 'S') == 0);
    CHECK(g_released == 1); /* the cancelled start's cfg */
    CHECK(do_connect(&x, JSON_B, NULL, NULL) == 0);
    fx_free(&x);
}

static void
reconnect_is_one_flush(void)
{
    fx_t x;
    fx_init(&x, 1);
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    flush(&x);
    CHECK(do_reconnect(&x, NULL) == 0);
    CHECK(do_connect(&x, JSON_B, NULL, NULL) == CMP_E_SESSION_ACTIVE);
    flush(&x);
    CHECK(strcmp(x.f.calls, "SCTS") == 0);
    CHECK(x.f.n_start == 2);
    CHECK(x.f.started_cfg[0] == x.f.started_cfg[1]);
    CHECK(strcmp(x.f.started_addr[1], "a.example") == 0);
    CHECK(g_released == 0);
    fx_free(&x);
    CHECK(g_released == 1); /* freed once, by session_ctl_free */
}

static void
reconnect_idle(void)
{
    fx_t x;
    fx_init(&x, 1);
    CHECK(do_reconnect(&x, NULL) == CMP_E_NOT_CONNECTED);
    flush(&x);
    CHECK(x.f.n == 0);
    fx_free(&x);
}

static void
on_closed_schedules_stop(void)
{
    fx_t x;
    fx_init(&x, 1);
    x.f.session = 1;
    session_ctl_on_state(x.sc, MQVPN_STATE_RECONNECTING, MQVPN_STATE_CLOSED);
    session_ctl_on_state(x.sc, MQVPN_STATE_RECONNECTING, MQVPN_STATE_CLOSED);
    CHECK(x.f.n == 0);
    flush(&x);
    CHECK(count(&x.f, 'T') == 1);
    CHECK(count(&x.f, 'C') == 0);
    CHECK(session_ctl_exit_requested(x.sc) == 0);
    fx_free(&x);
}

static void
stop_failure_exits(void)
{
    fx_t x;
    fx_init(&x, 1);
    x.f.session = 1;
    x.f.stop_result = -1;
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    flush(&x);
    CHECK(session_ctl_exit_code(x.sc) == 1);
    CHECK(session_ctl_exit_requested(x.sc) == 1);
    do_connect(&x, JSON_A, NULL, NULL);
    flush(&x);
    CHECK(count(&x.f, 'S') == 0);
    CHECK(x.f.session == 1);
    session_ctl_shutdown(x.sc);
    CHECK(count(&x.f, 'T') == 1); /* never stops again */
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    flush(&x);
    CHECK(count(&x.f, 'T') == 1);
    fx_free(&x);
}

static void
shutdown_failure_exits(void)
{
    for (int persistent = 0; persistent <= 1; persistent++) {
        fx_t x;
        fx_init(&x, persistent);
        session_ctl_connect_startup(x.sc);
        session_ctl_flush(x.sc);
        x.f.stop_result = -1;
        session_ctl_request_exit(x.sc);
        session_ctl_shutdown(x.sc);
        CHECK(count(&x.f, 'T') == 1);
        CHECK(session_ctl_exit_code(x.sc) == persistent);
        session_ctl_shutdown(x.sc); /* session still there: still no stop */
        CHECK(count(&x.f, 'T') == 1);
        fx_free(&x);
    }
}

static void
start_failure_case(session_start_result_t r, int code, int stop_result)
{
    fx_t x;
    char type[64], sev[16];
    fx_init(&x, 1);
    x.f.start_result = r;
    x.f.stop_result = stop_result;
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    flush(&x);
    CHECK(strcmp(x.f.calls, "ST") == 0);
    CHECK(x.obs.s.last_error_code == code);
    last_event_str(&x, 0, "type", type, sizeof(type));
    last_event_str(&x, 0, "severity", sev, sizeof(sev));
    CHECK(strcmp(type, "session.closed") == 0);
    CHECK(strcmp(sev, "error") == 0);
    CHECK(session_ctl_exit_code(x.sc) == (stop_result ? 1 : 0));
    CHECK(session_ctl_exit_requested(x.sc) == (stop_result ? 1 : 0));
    fx_free(&x);
}

static void
start_failure_stops_and_records(void)
{
    start_failure_case(SESSION_START_E_RESOLVE, 1005, 0);
    start_failure_case(SESSION_START_E_SETUP, 1014, 0);
    start_failure_case(SESSION_START_E_SETUP, 1014, -1);
}

static void
default_mode_on_closed_exits(void)
{
    fx_t x;
    fx_init(&x, 0);
    CHECK(x.ctl == NULL);
    session_ctl_connect_startup(x.sc);
    session_ctl_flush(x.sc);
    CHECK(count(&x.f, 'S') == 1);
    CHECK(strcmp(x.f.started_addr[0], "startup.example") == 0);
    session_ctl_on_state(x.sc, MQVPN_STATE_ESTABLISHED, MQVPN_STATE_CLOSED);
    CHECK(session_ctl_exit_requested(x.sc) == 1);
    session_ctl_flush(x.sc);
    CHECK(count(&x.f, 'T') == 0);
    CHECK(count(&x.f, 'C') == 0);
    session_ctl_shutdown(x.sc);
    CHECK(count(&x.f, 'T') == 1);
    CHECK(session_ctl_exit_code(x.sc) == 0);
    fx_free(&x);
}

static void
default_mode_start_failure(void)
{
    for (int persistent = 0; persistent <= 1; persistent++) {
        fx_t x;
        fx_init(&x, persistent);
        x.f.start_result = SESSION_START_E_SETUP;
        session_ctl_connect_startup(x.sc);
        session_ctl_flush(x.sc);
        CHECK(session_ctl_exit_requested(x.sc) == !persistent);
        CHECK(count(&x.f, 'C') == 0);
        fx_free(&x);
    }
}

static void
start_resets_session_values(void)
{
    fx_t x;
    fx_init(&x, 1);
    x.obs.s.reconnect_count = 3;
    x.obs.s.last_error_code = 1012;
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    CHECK(x.obs.s.last_error_code == 1012); /* nothing before flush */
    flush(&x);
    CHECK(x.obs.s.reconnect_count == 0);
    CHECK(x.obs.s.last_error_code == 0);
    fx_free(&x);
}

static void
close_hook_tunnel_closed(fake_t *f)
{
    session_ctl_on_tunnel_closed(f->sc, MQVPN_ERR_CLOSED, 0, NULL);
}

static void
requested_close_records_nothing(void)
{
    fx_t x;
    fx_init(&x, 1);
    x.f.session = 1;
    x.f.on_close = close_hook_tunnel_closed;
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    flush(&x);
    CHECK(x.obs.s.last_error_code == 0);
    fx_free(&x);

    fx_init(&x, 1);
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    flush(&x);
    session_ctl_on_tunnel_closed(x.sc, MQVPN_ERR_CLOSED, 0, NULL);
    CHECK(x.obs.s.last_error_code == 1012);
    fx_free(&x);
}

#define TIMEOUT_MSG "handshake timed out: no answer from the server"

static void
handshake_timeout_is_1004(void)
{
    fx_t x;
    fx_init(&x, 1);
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    flush(&x);
    CHECK(session_ctl_on_tunnel_closed(x.sc, MQVPN_ERR_CLOSED, 0, TIMEOUT_MSG) == 1);
    CHECK(x.obs.s.last_error_code == CMP_E_SERVER_UNREACHABLE);
    CHECK(strcmp(x.obs.s.last_error_msg, TIMEOUT_MSG) == 0);
    /* only the CLOSED reason reads as the timeout */
    CHECK(session_ctl_on_tunnel_closed(x.sc, MQVPN_ERR_AUTH, 0, TIMEOUT_MSG) == 1);
    CHECK(x.obs.s.last_error_code == CMP_E_AUTH_FAILED);
    fx_free(&x);
}

static void
closed_without_timeout_stays_1012(void)
{
    fx_t x;
    fx_init(&x, 1);
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    flush(&x);
    CHECK(session_ctl_on_tunnel_closed(x.sc, MQVPN_ERR_CLOSED, 0, NULL) == 1);
    CHECK(x.obs.s.last_error_code == CMP_E_CONNECTION_CLOSED);
    CHECK(strcmp(x.obs.s.last_error_msg, "connection closed") == 0);
    fx_free(&x);
}

static void
requested_close_returns_0(void)
{
    fx_t x;
    fx_init(&x, 1);
    x.f.session = 1;
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    flush(&x);
    CHECK(session_ctl_on_tunnel_closed(x.sc, MQVPN_ERR_CLOSED, 0, TIMEOUT_MSG) == 0);
    CHECK(x.obs.s.last_error_code == 0);
    fx_free(&x);
}

static void
close_hook_closed(fake_t *f)
{
    session_ctl_on_state(f->sc, MQVPN_STATE_RECONNECTING, MQVPN_STATE_CLOSED);
}

static void
disconnect_while_reconnecting_clears_error(void)
{
    fx_t x;
    char sev[16], state[32];
    fx_init(&x, 1);
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    flush(&x);
    session_ctl_on_state(x.sc, MQVPN_STATE_IDLE, MQVPN_STATE_CONNECTING);
    session_ctl_on_tunnel_closed(x.sc, MQVPN_ERR_AUTH, 0, NULL);
    session_ctl_on_state(x.sc, MQVPN_STATE_CONNECTING, MQVPN_STATE_RECONNECTING);
    session_ctl_on_reconnect_scheduled(x.sc, 5);
    CHECK(x.obs.s.last_error_code == CMP_E_AUTH_FAILED);
    CHECK(x.obs.s.next_retry_mono_ms != 0);
    x.f.on_close = close_hook_closed;
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    flush(&x);
    CHECK(strcmp(x.f.calls, "SCT") == 0);
    CHECK(x.obs.s.last_error_code == 0);
    CHECK(x.obs.s.next_retry_mono_ms == 0);
    last_event_str(&x, 0, "severity", sev, sizeof(sev));
    last_event_str(&x, 1, "state", state, sizeof(state));
    CHECK(strcmp(state, "closed") == 0);
    CHECK(strcmp(sev, "info") == 0);
    /* the CLOSED inside flush scheduled nothing */
    flush(&x);
    CHECK(strcmp(x.f.calls, "SCT") == 0);
    fx_free(&x);
}

static void
setup_failure_is_1003(void)
{
    fx_t x;
    fx_init(&x, 1);
    session_ctl_on_tunnel_closed(x.sc, MQVPN_ERR_CLOSED, 1, NULL);
    CHECK(x.obs.s.last_error_code == CMP_E_TUN_UNAVAILABLE);
    CHECK(strcmp(x.obs.s.last_error_msg, "tunnel setup failed") == 0);
    fx_free(&x);

    /* a requested close records it as well */
    fx_init(&x, 1);
    x.f.session = 1;
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    flush(&x);
    session_ctl_on_tunnel_closed(x.sc, MQVPN_ERR_CLOSED, 1, NULL);
    CHECK(x.obs.s.last_error_code == CMP_E_TUN_UNAVAILABLE);
    fx_free(&x);

    /* the platform order: recorded, then the disconnect reaches CLOSED, then
     * the destroy repeats it */
    fx_init(&x, 1);
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    flush(&x);
    session_ctl_on_state(x.sc, MQVPN_STATE_IDLE, MQVPN_STATE_CONNECTING);
    session_ctl_on_tunnel_closed(x.sc, MQVPN_ERR_CLOSED, 1, NULL);
    session_ctl_on_state(x.sc, MQVPN_STATE_CONNECTING, MQVPN_STATE_CLOSED);
    char type[64], sev[16];
    last_event_str(&x, 0, "type", type, sizeof(type));
    last_event_str(&x, 0, "severity", sev, sizeof(sev));
    CHECK(strcmp(type, "session.closed") == 0);
    CHECK(strcmp(sev, "error") == 0);
    yyjson_val *evs;
    yyjson_doc *d = read_events(x.obs.events, &evs);
    yyjson_val *le = yyjson_obj_get(
        yyjson_obj_get(yyjson_arr_get(evs, yyjson_arr_size(evs) - 1), "data"),
        "last_error");
    CHECK(yyjson_get_int(yyjson_obj_get(le, "code")) == CMP_E_TUN_UNAVAILABLE);
    yyjson_doc_free(d);
    size_t before = n_events(&x);
    flush(&x); /* the scheduled stop; its destroy reports tunnel_closed again */
    session_ctl_on_tunnel_closed(x.sc, MQVPN_ERR_CLOSED, 1, NULL);
    CHECK(n_events(&x) == before);
    CHECK(x.obs.s.last_error_code == CMP_E_TUN_UNAVAILABLE);
    fx_free(&x);
}

static void
on_state_records(void)
{
    fx_t x;
    char type[64];
    fx_init(&x, 1);
    session_ctl_on_state(x.sc, MQVPN_STATE_CONNECTING, MQVPN_STATE_ESTABLISHED);
    CHECK(x.obs.s.connected_wall_ms != 0);
    last_event_str(&x, 0, "type", type, sizeof(type));
    CHECK(strcmp(type, "session.connected") == 0);
    fx_free(&x);
}

static void
check_prev(fx_t *x, const char *want)
{
    char prev[32];
    session_ctl_on_state(x->sc, MQVPN_STATE_IDLE, MQVPN_STATE_CONNECTING);
    last_event_str(x, 1, "previous_state", prev, sizeof(prev));
    CHECK(strcmp(prev, want) == 0);
    /* only the first transition */
    session_ctl_on_state(x->sc, MQVPN_STATE_IDLE, MQVPN_STATE_CONNECTING);
    last_event_str(x, 1, "previous_state", prev, sizeof(prev));
    CHECK(strcmp(prev, "starting") == 0);
}

static void
first_transition_is_from_closed(void)
{
    fx_t x;
    fx_init(&x, 1);
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    flush(&x);
    check_prev(&x, "closed");
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    flush(&x);
    CHECK(do_connect(&x, JSON_B, NULL, NULL) == 0);
    flush(&x);
    check_prev(&x, "closed");
    CHECK(do_reconnect(&x, NULL) == 0);
    flush(&x);
    check_prev(&x, "closed");
    fx_free(&x);

    fx_init(&x, 0);
    session_ctl_connect_startup(x.sc);
    session_ctl_flush(x.sc);
    check_prev(&x, "starting");
    fx_free(&x);
}

static void
exit_drops_pending_start(void)
{
    fx_t x;
    fx_init(&x, 1);
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    session_ctl_request_exit(x.sc);
    CHECK(session_ctl_exit_requested(x.sc) == 1);
    flush(&x);
    CHECK(count(&x.f, 'S') == 0);
    CHECK(g_released == 1);
    session_ctl_shutdown(x.sc);
    CHECK(count(&x.f, 'T') == 0);
    CHECK(session_ctl_exit_code(x.sc) == 0);
    fx_free(&x);
}

static void
exit_during_pending_stop(void)
{
    fx_t x;
    fx_init(&x, 1);
    x.f.session = 1;
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    session_ctl_request_exit(x.sc);
    flush(&x);
    CHECK(count(&x.f, 'T') == 1);
    CHECK(session_ctl_exit_requested(x.sc) == 1);
    session_ctl_shutdown(x.sc);
    CHECK(count(&x.f, 'T') == 1);
    fx_free(&x);
}

static void
stop_hook_exit(fake_t *f)
{
    session_ctl_request_exit(f->sc);
}

static void
exit_while_stop_runs(void)
{
    fx_t x;
    fx_init(&x, 1);
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    flush(&x);
    x.f.on_stop = stop_hook_exit;
    CHECK(do_reconnect(&x, NULL) == 0);
    flush(&x);
    CHECK(count(&x.f, 'S') == 1);
    CHECK(session_ctl_exit_requested(x.sc) == 1);
    CHECK(session_ctl_exit_code(x.sc) == 0);
    fx_free(&x);
}

static void
cfg_lifetime(void)
{
    fx_t x;
    fx_init(&x, 1);
    CHECK(session_ctl_cfg(x.sc) == &x.startup);
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    flush(&x);
    const mqvpn_client_cfg_t *a = x.f.started_cfg[0];
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    flush(&x);
    CHECK(session_ctl_cfg(x.sc) == a);
    CHECK(strcmp(session_ctl_cfg(x.sc)->server_addr, "a.example") == 0);
    CHECK(do_connect(&x, JSON_B, NULL, NULL) == 0);
    CHECK(strcmp(session_ctl_cfg(x.sc)->server_addr, "a.example") == 0);
    flush(&x);
    CHECK(strcmp(session_ctl_cfg(x.sc)->server_addr, "b.example") == 0);
    CHECK(g_released == 1 && g_last_released == a);
    /* back to the startup config: the JSON one is released, startup never */
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    flush(&x);
    CHECK(do_connect(&x, NULL, NULL, NULL) == 0);
    flush(&x);
    CHECK(session_ctl_cfg(x.sc) == &x.startup);
    CHECK(g_released == 2);
    fx_free(&x);
    CHECK(g_released == 2);
}

static void
generation_counts_each_start(void)
{
    fx_t x;
    uint64_t g = 0;
    fx_init(&x, 1);
    CHECK(do_connect(&x, JSON_A, &g, NULL) == 0 && g == 1);
    CHECK(x.obs.generation == 0); /* reserved, not yet published */
    flush(&x);
    CHECK(x.obs.generation == 1);
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    flush(&x);
    CHECK(x.obs.generation == 1);
    CHECK(do_connect(&x, JSON_B, &g, NULL) == 0 && g == 2);
    flush(&x);
    CHECK(x.obs.generation == 2);
    CHECK(do_reconnect(&x, &g) == 0 && g == 3);
    flush(&x);
    CHECK(x.obs.generation == 3);
    /* a rejected request leaves the out value alone and uses no number */
    g = 99;
    CHECK(do_connect(&x, JSON_A, &g, NULL) == CMP_E_SESSION_ACTIVE && g == 99);
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    flush(&x);
    CHECK(do_connect(&x, "{}", &g, NULL) == CMP_E_CONFIG_INVALID && g == 99);
    CHECK(do_reconnect(&x, &g) == CMP_E_NOT_CONNECTED && g == 99);
    CHECK(do_connect(&x, JSON_A, &g, NULL) == 0 && g == 4);
    flush(&x);
    CHECK(x.obs.generation == 4);
    fx_free(&x);
}

static void
startup_start_counts(void)
{
    fx_t x;
    fx_init(&x, 0);
    session_ctl_connect_startup(x.sc);
    session_ctl_flush(x.sc);
    CHECK(x.obs.generation == 1);
    session_ctl_on_state(x.sc, MQVPN_STATE_IDLE, MQVPN_STATE_CONNECTING);
    CHECK(last_event_gen(&x) == 1);
    fx_free(&x);

    /* management off: no event log */
    fx_init(&x, 0);
    mgmt_events_free(x.obs.events);
    x.obs.events = NULL;
    session_ctl_connect_startup(x.sc);
    session_ctl_flush(x.sc);
    CHECK(x.obs.generation == 1);
    fx_free(&x);
}

static void
cancelled_start_number_not_reused(void)
{
    fx_t x;
    uint64_t g = 0;
    fx_init(&x, 1);
    CHECK(do_connect(&x, JSON_A, &g, NULL) == 0 && g == 1);
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    flush(&x);
    CHECK(x.obs.generation == 0);
    CHECK(count(&x.f, 'S') == 0);
    CHECK(do_connect(&x, JSON_B, &g, NULL) == 0 && g == 2);
    flush(&x);
    CHECK(x.obs.generation == 2);
    fx_free(&x);
}

static void
restart_teardown_keeps_old_number(void)
{
    fx_t x;
    uint64_t g = 0;
    fx_init(&x, 1);
    CHECK(do_connect(&x, JSON_A, &g, NULL) == 0 && g == 1);
    flush(&x);
    x.f.on_close = close_hook_closed;
    CHECK(do_reconnect(&x, &g) == 0 && g == 2);
    flush(&x);
    CHECK(strcmp(x.f.calls, "SCTS") == 0);
    CHECK(last_event_gen_of(&x, "session.closed") == 1);
    CHECK(x.obs.generation == 2);
    session_ctl_on_state(x.sc, MQVPN_STATE_IDLE, MQVPN_STATE_CONNECTING);
    CHECK(last_event_gen(&x) == 2);
    fx_free(&x);
}

static void
failed_start_carries_new_number(void)
{
    fx_t x;
    uint64_t g = 0;
    fx_init(&x, 1);
    x.f.start_result = SESSION_START_E_RESOLVE;
    CHECK(do_connect(&x, JSON_A, &g, NULL) == 0 && g == 1);
    flush(&x);
    CHECK(last_event_gen_of(&x, "session.closed") == 1);
    CHECK(x.obs.generation == 1);
    fx_free(&x);
}

static void
exit_keeps_reserved_number_unpublished(void)
{
    fx_t x;
    uint64_t g = 0;
    fx_init(&x, 1);
    CHECK(do_connect(&x, JSON_A, &g, NULL) == 0 && g == 1);
    session_ctl_request_exit(x.sc);
    flush(&x);
    CHECK(x.obs.generation == 0);
    fx_free(&x);
}

static void
pending_reports_scheduled_work(void)
{
    fx_t x;
    fx_init(&x, 1);
    CHECK(pending(&x) == 0);
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    CHECK(pending(&x) == 1);
    flush(&x);
    CHECK(pending(&x) == 0);
    CHECK(do_reconnect(&x, NULL) == 0);
    CHECK(pending(&x) == 1);
    flush(&x);
    CHECK(pending(&x) == 0);
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    CHECK(pending(&x) == 1);
    flush(&x);
    CHECK(pending(&x) == 0 && x.f.session == 0);
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    flush(&x);
    session_ctl_on_state(x.sc, MQVPN_STATE_ESTABLISHED, MQVPN_STATE_CLOSED);
    CHECK(pending(&x) == 1);
    flush(&x);
    CHECK(pending(&x) == 0);
    CHECK(do_connect(&x, JSON_A, NULL, NULL) == 0);
    CHECK(x.ctl->disconnect(x.ctl->ctx) == 0);
    CHECK(pending(&x) == 0); /* the start was cancelled */
    fx_free(&x);
}

int
main(void)
{
    connect_then_flush_starts();
    connect_twice_is_active();
    connect_startup_without_server();
    connect_invalid_json();
    ops_do_nothing_before_flush();
    disconnect_idle_is_ok();
    disconnect_then_flush_stops();
    disconnect_cancels_pending_start();
    reconnect_is_one_flush();
    reconnect_idle();
    on_closed_schedules_stop();
    stop_failure_exits();
    shutdown_failure_exits();
    start_failure_stops_and_records();
    default_mode_on_closed_exits();
    default_mode_start_failure();
    start_resets_session_values();
    requested_close_records_nothing();
    handshake_timeout_is_1004();
    closed_without_timeout_stays_1012();
    requested_close_returns_0();
    disconnect_while_reconnecting_clears_error();
    setup_failure_is_1003();
    on_state_records();
    first_transition_is_from_closed();
    exit_drops_pending_start();
    exit_during_pending_stop();
    exit_while_stop_runs();
    cfg_lifetime();
    generation_counts_each_start();
    startup_start_counts();
    cancelled_start_number_not_reused();
    restart_teardown_keeps_old_number();
    failed_start_carries_new_number();
    exit_keeps_reserved_number_unpublished();
    pending_reports_scheduled_work();
    if (g_failed) {
        fprintf(stderr, "%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_session_ctl: all passed\n");
    return 0;
}
