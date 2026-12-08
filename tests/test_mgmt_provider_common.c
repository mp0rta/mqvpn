// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#undef NDEBUG
#include "mgmt_provider_common.h"

#include <stdio.h>
#include <string.h>

static int g_failed = 0;

#define CHECK(cond)                                                         \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            g_failed++;                                                     \
        }                                                                   \
    } while (0)

#define MONO 100000u
#define WALL 1700000000000ull

static void
test_fill_session_from_obs(void)
{
    mgmt_obs_t o;
    mqvpn_client_cfg_t cfg;
    mgmt_snapshot_t s;
    memset(&o, 0, sizeof(o));
    memset(&cfg, 0, sizeof(cfg));
    memset(&s, 0, sizeof(s));

    o.started_mono_ms = MONO - 60000;
    o.s.connected_mono_ms = MONO - 10000;
    o.s.connected_wall_ms = WALL - 10000;
    o.s.next_retry_mono_ms = MONO + 5000;
    o.s.next_retry_wall_ms = WALL + 5000;
    o.s.reconnect_count = 3;
    o.generation = 7;
    o.s.last_error_code = 1004;
    strcpy(o.s.last_error_msg, "connection timeout");
    o.s.has_server_scheduler = 1;
    o.s.server_scheduler = MQVPN_SCHED_WLB;
    cfg.server_addr = "vpn.example.net";
    cfg.server_port = 8443;
    cfg.scheduler = MQVPN_SCHED_MINRTT;
    cfg.cc = MQVPN_CC_CUBIC;

    mgmt_prov_fill_session(&s, &o, &cfg, MONO, WALL);

    CHECK(s.now_ms == WALL);
    CHECK(s.process_uptime_ms == 60000);
    CHECK(s.session_uptime_ms == 10000);
    CHECK(s.connected_at_ms == WALL - 10000);
    CHECK(s.next_retry_at_ms == WALL + 5000);
    CHECK(s.reconnect_count == 3);
    CHECK(s.session_generation == 7);
    CHECK(s.last_error_code == 1004);
    CHECK(strcmp(s.last_error, "connection timeout") == 0);
    CHECK(strcmp(s.scheduler_requested, "minrtt") == 0);
    CHECK(strcmp(s.scheduler_applied, "wlb") == 0);
    CHECK(strcmp(s.congestion_control, "cubic") == 0);
    CHECK(strcmp(s.server_host, "vpn.example.net") == 0);
    CHECK(s.server_port == 8443);
    /* the OS part is left alone */
    CHECK(s.pid == 0 && s.server_resolved[0] == '\0' && s.n_paths == 0);

    /* no error, server did not say: both strings stay "" */
    memset(&s, 0, sizeof(s));
    o.s.last_error_code = 0;
    o.s.last_error_msg[0] = '\0';
    o.s.has_server_scheduler = 0;
    mgmt_prov_fill_session(&s, &o, &cfg, MONO, WALL);
    CHECK(s.last_error_code == 0 && s.last_error[0] == '\0');
    CHECK(s.scheduler_applied[0] == '\0');
}

/* the obs reason reaches the snapshot as recorded: code and text, no remapping */
static void
test_fill_session_copies_error(void)
{
    mgmt_obs_t o;
    mqvpn_client_cfg_t cfg;
    mgmt_snapshot_t s;
    memset(&o, 0, sizeof(o));
    memset(&cfg, 0, sizeof(cfg));
    memset(&s, 0, sizeof(s));
    cfg.server_addr = "h";
    o.s.last_error_code = 1005;
    strcpy(o.s.last_error_msg, "could not resolve the server address");
    mgmt_prov_fill_session(&s, &o, &cfg, MONO, WALL);
    CHECK(s.last_error_code == 1005);
    CHECK(strcmp(s.last_error, "could not resolve the server address") == 0);
}

/* not redundant mode: null (UNAVAILABLE), not an omitted key; redundant: obs value */
static void
test_fill_session_redundant_paused(void)
{
    mgmt_obs_t o;
    mqvpn_client_cfg_t cfg;
    mgmt_snapshot_t s;
    memset(&o, 0, sizeof(o));
    memset(&cfg, 0, sizeof(cfg));
    memset(&s, 0, sizeof(s));
    cfg.server_addr = "h";
    o.s.redundant_paused = 1;
    cfg.redundant = 0;
    mgmt_prov_fill_session(&s, &o, &cfg, MONO, WALL);
    CHECK(s.redundant_paused.state == MGMT_FIELD_UNAVAILABLE);

    cfg.redundant = 1;
    memset(&s, 0, sizeof(s));
    mgmt_prov_fill_session(&s, &o, &cfg, MONO, WALL);
    CHECK(s.redundant_paused.state == MGMT_FIELD_SET && s.redundant_paused.value == 1);
    o.s.redundant_paused = 0;
    mgmt_prov_fill_session(&s, &o, &cfg, MONO, WALL);
    CHECK(s.redundant_paused.state == MGMT_FIELD_SET && s.redundant_paused.value == 0);
}

static void
test_set_flag(void)
{
    mgmt_bool_field_t f = {MGMT_FIELD_UNSUPPORTED, 0};
    mgmt_prov_set_flag(&f, 7);
    CHECK(f.state == MGMT_FIELD_SET && f.value == 1);
    mgmt_prov_set_flag(&f, 0);
    CHECK(f.state == MGMT_FIELD_SET && f.value == 0);
}

/* "" until the tunnel is ready: status.get turns it into null */
static void
test_neg_name(void)
{
    CHECK(strcmp(mgmt_prov_neg_name(1, MQVPN_NEG_ON), "on") == 0);
    CHECK(strcmp(mgmt_prov_neg_name(1, MQVPN_NEG_REFUSED), "refused") == 0);
    CHECK(strcmp(mgmt_prov_neg_name(1, MQVPN_NEG_OFF), "off") == 0);
    CHECK(strcmp(mgmt_prov_neg_name(0, MQVPN_NEG_ON), "") == 0);
    CHECK(strcmp(mgmt_prov_neg_name(0, MQVPN_NEG_OFF), "") == 0);
}

static void
test_ops_without_client(void)
{
    mqvpn_client_state_t st;
    mqvpn_stats_t stats;
    mqvpn_path_info_t pi[2];
    mqvpn_client_path_stats_t ps[2];
    mgmt_reorder_stats_t rs;
    mgmt_snapshot_t s;
    int n = -1;

    CHECK(mgmt_prov_client_state(NULL, &st) == MGMT_PROV_UNAVAILABLE);
    CHECK(mgmt_prov_stats(NULL, &stats) == MGMT_PROV_UNAVAILABLE);
    CHECK(mgmt_prov_paths(NULL, pi, 2, &n) == MGMT_PROV_UNAVAILABLE);
    CHECK(mgmt_prov_path_stats(NULL, ps, sizeof(ps[0]), 2, &n) == MGMT_PROV_UNAVAILABLE);
    CHECK(mgmt_prov_reorder_stats(NULL, &rs) == MGMT_PROV_UNAVAILABLE);
    CHECK(n == -1);
    memset(&s, 0, sizeof(s));
    mgmt_prov_fill_negotiated(NULL, &s); /* no client: both stay "" (null) */
    CHECK(s.negotiated_reorder[0] == '\0' && s.negotiated_hybrid[0] == '\0');
}

int
main(void)
{
    test_fill_session_from_obs();
    test_fill_session_copies_error();
    test_fill_session_redundant_paused();
    test_set_flag();
    test_neg_name();
    test_ops_without_client();
    if (g_failed) {
        fprintf(stderr, "%d check(s) failed\n", g_failed);
        return 1;
    }
    puts("test_mgmt_provider_common: all passed");
    return 0;
}
