// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#undef NDEBUG
#include "mgmt_dispatch.h"
#include "mgmt_fake_provider.h"
#include "cmp_error.h"
#include "json_stats.h"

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

/* Send one request through the built-in table; caller frees the doc. */
static yyjson_doc *
call(mgmt_core_t *core, const char *method)
{
    char req[256];
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    int ec = 0;
    snprintf(req, sizeof(req), "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"%s\"}",
             method);
    free(g_line.buf);
    memset(&g_line, 0, sizeof(g_line));
    if (mgmt_dispatch_line(core, &conn, req, strlen(req), &g_line, &ec) != 0) return NULL;
    return yyjson_read(g_line.buf, g_line.len, YYJSON_READ_NOFLAG);
}

static yyjson_val *
result_of(yyjson_doc *d)
{
    return yyjson_obj_get(yyjson_doc_get_root(d), "result");
}

static int64_t
err_code_of(yyjson_doc *d)
{
    return yyjson_get_sint(
        yyjson_obj_get(yyjson_obj_get(yyjson_doc_get_root(d), "error"), "code"));
}

static void
fake_init(mgmt_fake_t *f)
{
    memset(f, 0, sizeof(*f));
    f->state = MQVPN_STATE_ESTABLISHED;
    f->stats.struct_size = sizeof(f->stats);
    f->stats.bytes_rx = 111;
    f->stats.bytes_tx = 222;
    f->stats.dgram_sent = 3;
    f->stats.dgram_recv = 4;
    f->stats.dgram_lost = 5;
    f->stats.dgram_acked = 6;
    f->stats.srtt_ms = 17;
    f->stats.pkts_lane_tcp = 10;
    f->stats.pkts_lane_dgram = 11;
    f->stats.pkts_lane_raw = 12;
    f->stats.pkts_lane_tcp_dropped = 13;
    f->stats.tcp_flows_active = 14;
    f->stats.tcp_flows_total = 15;
    f->stats.tcp_flows_rejected = 16;
    f->stats.raw_markers_active = 17;
    f->stats.udp_tx_sends = 20;
    f->stats.udp_tx_datagrams = 21;
}

static uint64_t
u(yyjson_val *o, const char *k)
{
    return yyjson_get_uint(yyjson_obj_get(o, k));
}

static void
test_json_stats_key_order(void)
{
    puts("test_json_stats_key_order");
    static const char *const want[] = {"pkts_lane_tcp",      "pkts_lane_dgram",
                                       "pkts_lane_raw",      "pkts_lane_tcp_dropped",
                                       "tcp_flows_active",   "tcp_flows_total",
                                       "tcp_flows_rejected", "raw_markers_active",
                                       "udp_tx_sends",       "udp_tx_datagrams"};
    mqvpn_stats_t st;
    memset(&st, 0, sizeof(st));
    yyjson_mut_doc *d = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *o = yyjson_mut_obj(d);
    CHECK(json_stats_add_hybrid(d, o, &st) && json_stats_add_udp_tx(d, o, &st));
    size_t i = 0, idx, max;
    yyjson_mut_val *k, *v;
    yyjson_mut_obj_foreach(o, idx, max, k, v)
    {
        CHECK(i < 10 && strcmp(yyjson_mut_get_str(k), want[i]) == 0);
        i++;
    }
    CHECK(i == 10);
    yyjson_mut_doc_free(d);
}

static void
test_stats_get(void)
{
    puts("test_stats_get");
    mgmt_fake_t f;
    fake_init(&f);
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = call(&core, "stats.get");
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *r = result_of(d);
    CHECK(u(r, "rx_bytes") == 111 && u(r, "tx_bytes") == 222);
    CHECK(u(r, "dgram_sent") == 3 && u(r, "dgram_acked") == 6);
    CHECK(yyjson_get_sint(yyjson_obj_get(r, "srtt_ms")) == 17);
    CHECK(u(r, "udp_tx_sends") == 20 && u(r, "udp_tx_datagrams") == 21);
    CHECK(yyjson_obj_get(r, "bytes_rx") == NULL && yyjson_obj_get(r, "bytes_tx") == NULL);
    CHECK(yyjson_obj_get(r, "pkts_lane_tcp") == NULL);
    yyjson_doc_free(d);
}

static void
test_stats_hybrid(void)
{
    puts("test_stats_hybrid");
    mgmt_fake_t f;
    fake_init(&f);
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = call(&core, "stats.hybrid");
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *r = result_of(d);
    CHECK(u(r, "pkts_lane_tcp") == 10 && u(r, "pkts_lane_dgram") == 11);
    CHECK(u(r, "pkts_lane_raw") == 12 && u(r, "pkts_lane_tcp_dropped") == 13);
    CHECK(u(r, "tcp_flows_active") == 14 && u(r, "tcp_flows_total") == 15);
    CHECK(u(r, "tcp_flows_rejected") == 16 && u(r, "raw_markers_active") == 17);
    CHECK(yyjson_obj_get(r, "rx_bytes") == NULL);
    yyjson_doc_free(d);
}

static void
test_stats_reorder(void)
{
    puts("test_stats_reorder");
    mgmt_fake_t f;
    fake_init(&f);
    f.reorder.delivered = 1;
    f.reorder.too_late_drop = 2;
    f.reorder.gap_timeout = 3;
    f.reorder.residence_max_us = 4;
    f.reorder.buffered_p50_ms = 12.5;
    f.reorder.buffered_p99_ms = 80.0;
    for (int i = 0; i < MQVPN_REORDER_LAT_BUCKETS; i++)
        f.reorder.residence_bucket[i] = (uint64_t)i + 1;
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = call(&core, "stats.reorder");
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *r = result_of(d);
    CHECK(yyjson_obj_size(r) == 18);
    static const char *const first15[] = {"delivered",
                                          "too_late_drop",
                                          "duplicate_drop",
                                          "per_flow_limit_drop",
                                          "pool_drop",
                                          "reset_discard",
                                          "gap",
                                          "gap_filled",
                                          "gap_timeout",
                                          "gap_overflow",
                                          "gap_demote",
                                          "gap_reset",
                                          "ack_demote",
                                          "window_slide",
                                          "residence_max_us"};
    size_t idx, max;
    yyjson_val *key, *val;
    yyjson_obj_foreach(r, idx, max, key, val)
    {
        if (idx < 15) CHECK(strcmp(yyjson_get_str(key), first15[idx]) == 0);
        if (idx == 17) CHECK(strcmp(yyjson_get_str(key), "residence_buckets") == 0);
    }
    yyjson_val *p50 = yyjson_obj_get(r, "buffered_p50_ms");
    yyjson_val *p99 = yyjson_obj_get(r, "buffered_p99_ms");
    CHECK(p50 && yyjson_is_real(p50) && yyjson_get_real(p50) == 12.5);
    CHECK(p99 && yyjson_is_real(p99) && yyjson_get_real(p99) == 80.0);
    CHECK(u(r, "delivered") == 1 && u(r, "too_late_drop") == 2);
    CHECK(u(r, "gap_timeout") == 3 && u(r, "residence_max_us") == 4);
    CHECK(yyjson_obj_get(r, "duplicate_drop") != NULL);
    yyjson_val *b = yyjson_obj_get(r, "residence_buckets");
    CHECK(yyjson_arr_size(b) == MQVPN_REORDER_LAT_BUCKETS);
    for (size_t i = 0; i < MQVPN_REORDER_LAT_BUCKETS; i++)
        CHECK(yyjson_is_uint(yyjson_arr_get(b, i)) &&
              yyjson_get_uint(yyjson_arr_get(b, i)) == i + 1);
    yyjson_doc_free(d);

    /* a provider that leaves the buckets alone: twelve zeros */
    fake_init(&f);
    core.provider = mgmt_fake_provider(&f);
    d = call(&core, "stats.reorder");
    CHECK(d != NULL);
    if (!d) return;
    b = yyjson_obj_get(result_of(d), "residence_buckets");
    CHECK(yyjson_arr_size(b) == MQVPN_REORDER_LAT_BUCKETS);
    for (size_t i = 0; i < MQVPN_REORDER_LAT_BUCKETS; i++)
        CHECK(yyjson_is_uint(yyjson_arr_get(b, i)) &&
              yyjson_get_uint(yyjson_arr_get(b, i)) == 0);
    yyjson_doc_free(d);
}

static void
test_stats_no_client(void)
{
    puts("test_stats_no_client");
    static const char *const m[] = {"stats.get", "stats.hybrid", "stats.reorder"};
    mgmt_fake_t f;
    fake_init(&f);
    f.rc_stats = MGMT_PROV_UNAVAILABLE;
    f.rc_reorder = MGMT_PROV_UNAVAILABLE;
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    for (int i = 0; i < 3; i++) {
        yyjson_doc *d = call(&core, m[i]);
        CHECK(d != NULL);
        if (!d) continue;
        CHECK(err_code_of(d) == 1000);
        yyjson_doc_free(d);
    }
    mgmt_core_t bare = {.endpoint_version = "t", .provider = NULL};
    for (int i = 0; i < 3; i++) {
        yyjson_doc *d = call(&bare, m[i]);
        CHECK(d != NULL && err_code_of(d) == 1000);
        if (d) yyjson_doc_free(d);
    }
}

static void
test_stats_reorder_unsupported(void)
{
    puts("test_stats_reorder_unsupported");
    mgmt_fake_t f;
    fake_init(&f);
    f.rc_reorder = MGMT_PROV_UNSUPPORTED;
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = call(&core, "stats.reorder");
    CHECK(d != NULL && err_code_of(d) == -32006);
    if (d) yyjson_doc_free(d);
    /* the other two are unaffected */
    d = call(&core, "stats.get");
    CHECK(d != NULL && result_of(d) != NULL);
    if (d) yyjson_doc_free(d);
}

int
main(void)
{
    test_json_stats_key_order();
    test_stats_get();
    test_stats_hybrid();
    test_stats_reorder();
    test_stats_no_client();
    test_stats_reorder_unsupported();
    free(g_line.buf);
    return g_failed ? 1 : 0;
}
