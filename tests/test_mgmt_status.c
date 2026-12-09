// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#undef NDEBUG
#include "mgmt_dispatch.h"
#include "mgmt_fake_provider.h"
#include "mgmt_provider.h"
#include "cmp_error.h"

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

#define REQ "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"status.get\"}"

static mgmt_line_t g_line;

/* Send status.get through the built-in table; caller frees the doc. */
static yyjson_doc *
status_req(mgmt_core_t *core)
{
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    int ec = 0;
    free(g_line.buf);
    memset(&g_line, 0, sizeof(g_line));
    if (mgmt_dispatch_line(core, &conn, REQ, strlen(REQ), &g_line, &ec) != 0) return NULL;
    return yyjson_read(g_line.buf, g_line.len, YYJSON_READ_NOFLAG);
}

static yyjson_val *
result_of(yyjson_doc *d)
{
    return yyjson_obj_get(yyjson_doc_get_root(d), "result");
}

static yyjson_val *
path(yyjson_val *v, const char *k1, const char *k2)
{
    v = yyjson_obj_get(v, k1);
    return k2 ? yyjson_obj_get(v, k2) : v;
}

static int
err_code_of(yyjson_doc *d)
{
    return (int)yyjson_get_sint(
        yyjson_obj_get(yyjson_obj_get(yyjson_doc_get_root(d), "error"), "code"));
}

static void
fake_init(mgmt_fake_t *f)
{
    memset(f, 0, sizeof(*f));
    f->state = MQVPN_STATE_ESTABLISHED;
    f->snap.pid = 1234;
    f->snap.now_ms = 1761219245000ULL - 100000;
    f->snap.process_uptime_ms = 8200000;
    strcpy(f->snap.scheduler_requested, "wlb");
    strcpy(f->snap.scheduler_applied, "wlb");
    strcpy(f->snap.congestion_control, "bbr2");
    strcpy(f->snap.server_host, "tokyo.example.com");
    f->snap.server_port = 443;
    strcpy(f->snap.server_resolved, "203.0.113.10");
    strcpy(f->snap.tun_name, "mqvpn0");
    f->snap.tun_up = 1;
    f->snap.tun_mtu = 1382;
    strcpy(f->snap.tun_ipv4, "10.0.0.2");
    f->snap.routes_managed = (mgmt_bool_field_t){MGMT_FIELD_SET, 1};
    f->snap.routes_applied = (mgmt_bool_field_t){MGMT_FIELD_SET, 1};
    f->snap.dns_managed = (mgmt_bool_field_t){MGMT_FIELD_SET, 1};
    f->snap.dns_applied = (mgmt_bool_field_t){MGMT_FIELD_SET, 1};
    f->snap.killswitch_enabled = (mgmt_bool_field_t){MGMT_FIELD_SET, 0};
    f->snap.killswitch_active = (mgmt_bool_field_t){MGMT_FIELD_SET, 0};
    f->stats.bytes_rx = 84200000000ULL;
    f->stats.bytes_tx = 7400000000ULL;
    f->n_paths = 3;
    f->paths[0].status = MQVPN_PATH_ACTIVE;
    f->paths[1].status = MQVPN_PATH_ACTIVE;
    f->paths[2].status = MQVPN_PATH_STANDBY;
}

static void
test_status_connected(void)
{
    puts("test_status_connected");
    mgmt_fake_t f;
    fake_init(&f);
    f.snap.connected_at_ms = f.snap.now_ms - 6138000;
    f.snap.session_uptime_ms = 6138000;
    f.snap.session_generation = 4;
    mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                        .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *r = result_of(d);
    CHECK(r != NULL);
    CHECK(strcmp(yyjson_get_str(path(r, "schema_version", NULL)), "1.0") == 0);
    CHECK(strcmp(yyjson_get_str(path(r, "client_process", "version")), "9.9.9-test") ==
          0);
    CHECK(yyjson_get_sint(path(r, "client_process", "pid")) == 1234);
    CHECK(yyjson_get_uint(path(r, "client_process", "uptime_seconds")) == 8200);
    CHECK(yyjson_get_uint(path(r, "session", "generation")) == 4);
    yyjson_obj_iter it = yyjson_obj_iter_with(path(r, "session", NULL));
    CHECK(yyjson_equals_str(yyjson_obj_iter_next(&it), "generation")); /* first member */
    CHECK(strcmp(yyjson_get_str(path(r, "session", "state")), "connected") == 0);
    CHECK(strcmp(yyjson_get_str(path(r, "session", "health")), "healthy") == 0);
    CHECK(yyjson_get_uint(path(r, "session", "uptime_seconds")) == 6138);
    CHECK(yyjson_is_str(path(r, "session", "connected_at")));
    CHECK(yyjson_is_null(path(r, "session", "last_error")));
    CHECK(yyjson_is_null(path(r, "session", "next_retry_at")));
    CHECK(yyjson_get_bool(path(r, "server", "authenticated")));
    CHECK(strcmp(yyjson_get_str(path(r, "tunnel", "state")), "up") == 0);
    CHECK(yyjson_is_null(path(r, "tunnel", "ipv6")));
    CHECK(yyjson_get_uint(path(r, "traffic", "rx_bytes")) == f.stats.bytes_rx);
    CHECK(yyjson_get_uint(path(r, "traffic", "tx_bytes")) == f.stats.bytes_tx);
    yyjson_val *mp = path(r, "multipath", NULL);
    CHECK(yyjson_get_sint(yyjson_obj_get(mp, "configured_path_count")) == 3);
    CHECK(yyjson_get_sint(yyjson_obj_get(mp, "active_path_count")) == 2);
    CHECK(yyjson_get_sint(yyjson_obj_get(mp, "standby_path_count")) == 1);
    CHECK(yyjson_arr_size(path(r, "paths", NULL)) == 3);
    puts(g_line.buf);
    yyjson_doc_free(d);
}

static void
test_status_reconnecting(void)
{
    puts("test_status_reconnecting");
    mgmt_fake_t f;
    fake_init(&f);
    f.state = MQVPN_STATE_RECONNECTING;
    f.snap.last_error_code = 1012;
    strcpy(f.snap.last_error, "connection closed");
    f.snap.next_retry_at_ms = 1761219245000ULL;
    f.snap.reconnect_count = 2;
    mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                        .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *r = result_of(d);
    CHECK(strcmp(yyjson_get_str(path(r, "session", "state")), "reconnecting") == 0);
    CHECK(strcmp(yyjson_get_str(path(r, "session", "health")), "unknown") == 0);
    CHECK(yyjson_get_sint(path(path(r, "session", NULL), "last_error", "code")) == 1012);
    CHECK(strcmp(yyjson_get_str(path(path(r, "session", NULL), "last_error", "message")),
                 "connection closed") == 0);
    CHECK(strcmp(yyjson_get_str(path(r, "session", "next_retry_at")),
                 "2025-10-23T11:34:05.000Z") == 0);
    CHECK(yyjson_is_null(path(r, "session", "connected_at")));
    CHECK(!yyjson_get_bool(path(r, "server", "authenticated")));
    yyjson_doc_free(d);
}

static void
test_status_next_retry_only_while_reconnecting(void)
{
    puts("test_status_next_retry_only_while_reconnecting");
    mgmt_fake_t f;
    fake_init(&f);
    f.snap.next_retry_at_ms = 1761219245000ULL;
    mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                        .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    CHECK(yyjson_is_null(path(result_of(d), "session", "next_retry_at")));
    yyjson_doc_free(d);
}

static void
test_status_no_client(void)
{
    puts("test_status_no_client");
    mgmt_fake_t f;
    fake_init(&f);
    f.rc_state = f.rc_stats = f.rc_paths = MGMT_PROV_UNAVAILABLE;
    mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                        .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *r = result_of(d);
    CHECK(r != NULL);
    if (r) {
        CHECK(strcmp(yyjson_get_str(path(r, "session", "state")), "starting") == 0);
        CHECK(yyjson_is_null(path(r, "traffic", NULL)));
        CHECK(yyjson_get_sint(path(r, "multipath", "configured_path_count")) == 0);
        CHECK(yyjson_get_sint(path(r, "multipath", "active_path_count")) == 0);
        CHECK(yyjson_get_sint(path(r, "multipath", "standby_path_count")) == 0);
    }
    yyjson_doc_free(d);
}

static void
test_status_state_out_of_range(void)
{
    puts("test_status_state_out_of_range");
    mgmt_fake_t f;
    fake_init(&f);
    f.state = MQVPN_STATE__COUNT;
    mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                        .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    CHECK(err_code_of(d) == -32603);
    yyjson_doc_free(d);
}

static void
test_status_bool_fields(void)
{
    puts("test_status_bool_fields");
    mgmt_fake_t f;
    fake_init(&f);
    f.snap.dns_applied.state = MGMT_FIELD_UNSUPPORTED;
    f.snap.routes_applied.state = MGMT_FIELD_UNAVAILABLE;
    mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                        .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *t = path(result_of(d), "tunnel", NULL);
    CHECK(yyjson_obj_get(yyjson_obj_get(t, "dns"), "applied") == NULL);
    CHECK(yyjson_get_bool(path(t, "dns", "managed")));
    CHECK(yyjson_is_null(path(t, "routes", "applied")));
    CHECK(yyjson_is_bool(path(t, "kill_switch", "enabled")) &&
          !yyjson_get_bool(path(t, "kill_switch", "enabled")));
    yyjson_doc_free(d);
    f.snap.dns_applied = (mgmt_bool_field_t){MGMT_FIELD_SET, 1};
    d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    CHECK(yyjson_get_bool(path(path(result_of(d), "tunnel", NULL), "dns", "applied")));
    yyjson_doc_free(d);
}

static void
test_status_redundant_paused(void)
{
    puts("test_status_redundant_paused");
    mgmt_fake_t f;
    fake_init(&f);
    mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                        .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = status_req(&core); /* UNSUPPORTED: key omitted */
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *mp = path(result_of(d), "multipath", NULL);
    CHECK(mp && yyjson_obj_get(mp, "redundant_paused") == NULL);
    yyjson_doc_free(d);

    f.snap.redundant_paused.state = MGMT_FIELD_UNAVAILABLE; /* not redundant mode */
    d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    mp = path(result_of(d), "multipath", NULL);
    CHECK(yyjson_is_null(yyjson_obj_get(mp, "redundant_paused")));
    yyjson_doc_free(d);

    f.snap.redundant_paused = (mgmt_bool_field_t){MGMT_FIELD_SET, 1};
    d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    mp = path(result_of(d), "multipath", NULL);
    CHECK(yyjson_is_true(yyjson_obj_get(mp, "redundant_paused")));
    yyjson_doc_free(d);

    f.snap.redundant_paused = (mgmt_bool_field_t){MGMT_FIELD_SET, 0};
    d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    mp = path(result_of(d), "multipath", NULL);
    CHECK(yyjson_is_false(yyjson_obj_get(mp, "redundant_paused")));
    yyjson_doc_free(d);
}

static void
test_status_scheduler_applied_null(void)
{
    puts("test_status_scheduler_applied_null");
    mgmt_fake_t f;
    fake_init(&f);
    f.snap.scheduler_applied[0] = '\0';
    mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                        .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *s = path(path(result_of(d), "multipath", NULL), "scheduler", NULL);
    CHECK(yyjson_is_null(yyjson_obj_get(s, "applied")));
    CHECK(strcmp(yyjson_get_str(yyjson_obj_get(s, "requested")), "wlb") == 0);
    yyjson_doc_free(d);
}

static void
test_status_negotiated(void)
{
    puts("test_status_negotiated");
    mgmt_fake_t f;
    fake_init(&f);
    strcpy(f.snap.negotiated_reorder, "refused");
    strcpy(f.snap.negotiated_hybrid, "on");
    mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                        .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *n = path(result_of(d), "negotiated", NULL);
    CHECK(yyjson_equals_str(yyjson_obj_get(n, "reorder"), "refused"));
    CHECK(yyjson_equals_str(yyjson_obj_get(n, "hybrid"), "on"));
    yyjson_doc_free(d);
}

/* "" (tunnel not ready, or no client) -> both members null, not absent */
static void
test_status_negotiated_null(void)
{
    puts("test_status_negotiated_null");
    mgmt_fake_t f;
    fake_init(&f);
    mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                        .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *n = path(result_of(d), "negotiated", NULL);
    CHECK(yyjson_is_obj(n));
    CHECK(yyjson_is_null(yyjson_obj_get(n, "reorder")));
    CHECK(yyjson_is_null(yyjson_obj_get(n, "hybrid")));
    yyjson_doc_free(d);
}

static void
test_status_no_provider(void)
{
    puts("test_status_no_provider");
    mgmt_core_t core = {.endpoint_version = "9.9.9-test", .provider = NULL};
    yyjson_doc *d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    CHECK(err_code_of(d) == 1000);
    yyjson_doc_free(d);
}

static void
test_status_last_error_is_cmp_code(void)
{
    puts("test_status_last_error_is_cmp_code");
    mgmt_fake_t f;
    fake_init(&f);
    f.state = MQVPN_STATE_CLOSED;
    f.snap.last_error_code = 1003;
    strcpy(f.snap.last_error, "tunnel setup failed");
    mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                        .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *le = path(path(result_of(d), "session", NULL), "last_error", NULL);
    CHECK(yyjson_obj_size(le) == 2);
    CHECK(yyjson_get_sint(yyjson_obj_get(le, "code")) == 1003);
    CHECK(strcmp(yyjson_get_str(yyjson_obj_get(le, "message")), "tunnel setup failed") ==
          0);
    yyjson_doc_free(d);
}

static int
no_secret_key(yyjson_val *v)
{
    size_t i, n;
    yyjson_val *k, *x;
    int ok = 1;
    if (yyjson_is_obj(v)) {
        yyjson_obj_foreach(v, i, n, k, x)
        {
            ok &= strcmp(yyjson_get_str(k), "auth_key") != 0 &&
                  strcmp(yyjson_get_str(k), "psk") != 0 &&
                  strcmp(yyjson_get_str(k), "key") != 0 && no_secret_key(x);
        }
    } else if (yyjson_is_arr(v)) {
        yyjson_arr_foreach(v, i, n, x) ok &= no_secret_key(x);
    }
    return ok;
}

static void
test_status_no_secret(void)
{
    puts("test_status_no_secret");
    mgmt_fake_t f;
    fake_init(&f);
    mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                        .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    CHECK(no_secret_key(yyjson_doc_get_root(d)));
    yyjson_doc_free(d);
}

static void
test_status_capability_advertised(void)
{
    puts("test_status_capability_advertised");
    mgmt_fake_t f;
    fake_init(&f);
    mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                        .provider = mgmt_fake_provider(&f)};
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 0};
    const char *hello = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.hello\","
                        "\"params\":{\"cmp_versions\":[\"1.0\"]}}";
    mgmt_line_t out = {0};
    int ec = 0;
    CHECK(mgmt_dispatch_line(&core, &conn, hello, strlen(hello), &out, &ec) == 0);
    yyjson_doc *d = yyjson_read(out.buf, out.len, YYJSON_READ_NOFLAG);
    CHECK(d != NULL);
    if (d) {
        yyjson_val *caps = path(result_of(d), "capabilities", NULL);
        CHECK(yyjson_arr_size(caps) == 4 &&
              strcmp(yyjson_get_str(yyjson_arr_get_first(caps)), "status") == 0);
        yyjson_doc_free(d);
    }
    free(out.buf);
}

/* hello, version, status in that order; each doc is NULL on a failed dispatch */
static void
identity_reqs(mgmt_core_t *core, yyjson_doc *docs[3])
{
    static const char *const reqs[2] = {
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.hello\","
        "\"params\":{\"cmp_versions\":[\"1.0\"]}}",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"system.version\"}"};
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 0};
    for (int i = 0; i < 2; i++) {
        mgmt_line_t out = {0};
        int ec = 0;
        docs[i] =
            mgmt_dispatch_line(core, &conn, reqs[i], strlen(reqs[i]), &out, &ec) == 0
                ? yyjson_read(out.buf, out.len, YYJSON_READ_NOFLAG)
                : NULL;
        free(out.buf);
    }
    docs[2] = status_req(core);
}

static void
test_instance_id_present(void)
{
    puts("test_instance_id_present");
    mgmt_fake_t f;
    fake_init(&f);
    mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                        .provider = mgmt_fake_provider(&f),
                        .instance_id = "0123456789abcdef0123456789abcdef"};
    yyjson_doc *d[3];
    identity_reqs(&core, d);
    for (int i = 0; i < 3; i++) {
        CHECK(d[i] != NULL);
        if (!d[i]) continue;
        yyjson_val *r = result_of(d[i]);
        if (i == 2) r = path(r, "client_process", NULL);
        const char *id = yyjson_get_str(yyjson_obj_get(r, "instance_id"));
        CHECK(id && strcmp(id, core.instance_id) == 0);
        yyjson_doc_free(d[i]);
    }
}

static void
test_instance_id_omitted_when_empty(void)
{
    puts("test_instance_id_omitted_when_empty");
    mgmt_fake_t f;
    fake_init(&f);
    mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                        .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d[3];
    identity_reqs(&core, d);
    for (int i = 0; i < 3; i++) {
        CHECK(d[i] != NULL);
        if (!d[i]) continue;
        yyjson_val *r = result_of(d[i]);
        CHECK(r != NULL);
        if (i == 2) r = path(r, "client_process", NULL);
        CHECK(r != NULL && yyjson_obj_get(r, "instance_id") == NULL);
        yyjson_doc_free(d[i]);
    }
}

/* provider writes only a few fields: the rest must read as empty, not stack bytes */
static int
sparse_snapshot(void *ctx, mgmt_snapshot_t *out)
{
    (void)ctx;
    out->pid = 7;
    out->now_ms = 1000;
    strcpy(out->server_host, "h");
    out->last_error_code = 1006; /* code without a message */
    return MGMT_PROV_OK;
}

static void
test_status_sparse_snapshot(void)
{
    puts("test_status_sparse_snapshot");
    mgmt_fake_t f;
    fake_init(&f);
    mgmt_provider_t p = *mgmt_fake_provider(&f);
    p.snapshot = sparse_snapshot;
    mgmt_core_t core = {.endpoint_version = "9.9.9-test", .provider = &p};
    yyjson_doc *d = status_req(&core);
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *r = result_of(d);
    CHECK(r != NULL);
    if (r) {
        CHECK(yyjson_is_uint(path(r, "session", "generation")));
        CHECK(yyjson_get_uint(path(r, "session", "generation")) == 0);
        CHECK(yyjson_is_null(path(r, "server", "resolved_address")));
        CHECK(yyjson_is_null(path(r, "tunnel", "ipv4")));
        CHECK(strcmp(yyjson_get_str(path(r, "tunnel", "name")), "") == 0);
        CHECK(yyjson_obj_get(path(r, "tunnel", "dns"), "applied") == NULL);
        CHECK(yyjson_obj_get(path(r, "tunnel", "dns"), "managed") == NULL);
        CHECK(yyjson_is_null(path(path(r, "multipath", NULL), "scheduler", "requested")));
        /* empty message falls back to the code's default text */
        CHECK(strcmp(
                  yyjson_get_str(path(path(r, "session", NULL), "last_error", "message")),
                  "tls handshake failed") == 0);
    }
    yyjson_doc_free(d);
}

static void
test_status_state_names(void)
{
    puts("test_status_state_names");
    static const char *const want[MQVPN_STATE__COUNT] = {
        [MQVPN_STATE_IDLE] = "starting",
        [MQVPN_STATE_CONNECTING] = "connecting",
        [MQVPN_STATE_AUTHENTICATING] = "authenticating",
        [MQVPN_STATE_TUNNEL_READY] = "tunnel_ready",
        [MQVPN_STATE_ESTABLISHED] = "connected",
        [MQVPN_STATE_RECONNECTING] = "reconnecting",
        [MQVPN_STATE_CLOSED] = "closed",
    };
    for (int s = 0; s < MQVPN_STATE__COUNT; s++) {
        mgmt_fake_t f;
        fake_init(&f);
        f.state = (mqvpn_client_state_t)s;
        mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                            .provider = mgmt_fake_provider(&f)};
        yyjson_doc *d = status_req(&core);
        CHECK(d != NULL);
        if (!d) continue;
        CHECK(strcmp(yyjson_get_str(path(result_of(d), "session", "state")), want[s]) ==
              0);
        yyjson_doc_free(d);
    }
}

static void
test_fmt_utc_ms(void)
{
    puts("test_fmt_utc_ms");
    char b[32];
    mgmt_fmt_utc_ms(0, b, sizeof(b));
    CHECK(strcmp(b, "1970-01-01T00:00:00.000Z") == 0);
    mgmt_fmt_utc_ms(1782864000999ULL, b, sizeof(b)); /* a month boundary */
    CHECK(strcmp(b, "2026-07-01T00:00:00.999Z") == 0);
    mgmt_fmt_utc_ms(951782400000ULL + 86399000ULL, b, sizeof(b)); /* 2000-02-29 */
    CHECK(strcmp(b, "2000-02-29T23:59:59.000Z") == 0);
}

static void
test_status_invalid_utf8(void)
{
    puts("test_status_invalid_utf8");
    static const char *const bad[] = {"\xff\xfe", "\xe3\x82", "\x83\x43"};
    for (size_t b = 0; b < sizeof(bad) / sizeof(bad[0]); b++) {
        mgmt_fake_t f;
        fake_init(&f);
        strcpy(f.snap.tun_name, bad[b]);
        strcpy(f.snap.server_host, bad[b]);
        strcpy(f.snap.server_resolved, bad[b]);
        strcpy(f.snap.tun_ipv4, bad[b]);
        strcpy(f.snap.scheduler_applied, bad[b]);
        strcpy(f.snap.congestion_control, bad[b]);
        f.snap.last_error_code = 1012;
        strcpy(f.snap.last_error, bad[b]);
        mgmt_core_t core = {.endpoint_version = "9.9.9-test",
                            .provider = mgmt_fake_provider(&f)};
        yyjson_doc *d = status_req(&core);
        CHECK(d != NULL && result_of(d) != NULL);
        if (!d || !result_of(d)) continue;
        yyjson_val *r = result_of(d);
        CHECK(strcmp(yyjson_get_str(path(r, "tunnel", "name")), "") == 0);
        CHECK(strcmp(yyjson_get_str(path(r, "server", "host")), "") == 0);
        CHECK(yyjson_is_null(path(r, "server", "resolved_address")));
        CHECK(yyjson_is_null(path(r, "tunnel", "ipv4")));
        CHECK(yyjson_is_null(path(path(r, "multipath", NULL), "scheduler", "applied")));
        CHECK(strcmp(yyjson_get_str(path(r, "multipath", "congestion_control")), "") ==
              0);
        CHECK(strcmp(
                  yyjson_get_str(path(path(r, "session", NULL), "last_error", "message")),
                  "") == 0);
        /* everything else is intact */
        CHECK(strcmp(yyjson_get_str(path(r, "session", "state")), "connected") == 0);
        CHECK(yyjson_get_sint(path(r, "server", "port")) == 443);
        CHECK(yyjson_get_sint(path(r, "tunnel", "mtu")) == 1382);
        CHECK(strcmp(yyjson_get_str(
                         path(path(r, "multipath", NULL), "scheduler", "requested")),
                     "wlb") == 0);
        yyjson_doc_free(d);
    }
}

int
main(void)
{
    test_status_connected();
    test_status_reconnecting();
    test_status_next_retry_only_while_reconnecting();
    test_status_no_client();
    test_status_state_out_of_range();
    test_status_bool_fields();
    test_status_redundant_paused();
    test_status_scheduler_applied_null();
    test_status_negotiated();
    test_status_negotiated_null();
    test_status_no_provider();
    test_status_last_error_is_cmp_code();
    test_status_no_secret();
    test_status_capability_advertised();
    test_instance_id_present();
    test_instance_id_omitted_when_empty();
    test_status_sparse_snapshot();
    test_status_state_names();
    test_fmt_utc_ms();
    test_status_invalid_utf8();
    free(g_line.buf);
    return g_failed ? 1 : 0;
}
