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
    CHECK(mgmt_prov_timeout_message(NULL) == NULL);
    CHECK(n == -1);
    memset(&s, 0, sizeof(s));
    mgmt_prov_fill_negotiated(NULL, &s); /* no client: both stay "" (null) */
    CHECK(s.negotiated_reorder[0] == '\0' && s.negotiated_hybrid[0] == '\0');

    mgmt_path_error_t e;
    mqvpn_path_status_t ps_st;
    memset(&e, 0x55, sizeof(e));
    mgmt_prov_path_error(NULL, 1, &e);
    CHECK(e.code == 0 && e.message[0] == '\0');
    CHECK(mgmt_prov_path_attempt_failed(NULL, 1, 0, &ps_st) == 0);
}

/* Which paths report a failed connection: one the server did not answer on
 * or that could not send (a dropped one said so when it closed), never when
 * the platform aborted the tunnel setup (1003, no path's doing). */
static void
test_fail_reported(void)
{
    static const struct {
        mqvpn_path_fail_t fail;
        int setup_failed, want;
    } rows[] = {
        {MQVPN_PATH_FAIL_NONE, 0, 0}, {MQVPN_PATH_FAIL_NO_ANSWER, 0, 1},
        {MQVPN_PATH_FAIL_SEND, 0, 1}, {MQVPN_PATH_FAIL_DROPPED, 0, 0},
        {MQVPN_PATH_FAIL_NONE, 1, 0}, {MQVPN_PATH_FAIL_NO_ANSWER, 1, 0},
        {MQVPN_PATH_FAIL_SEND, 1, 0}, {MQVPN_PATH_FAIL_DROPPED, 1, 0},
    };
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        int got = mgmt_prov_fail_reported(rows[i].fail, rows[i].setup_failed);
        if (got != rows[i].want) {
            fprintf(stderr, "FAIL fail_reported row %zu: got %d\n", i, got);
            g_failed++;
        }
    }
}

/* Every cause the library records, as a path's last_error. */
static void
test_path_error_from(void)
{
    static const struct {
        mqvpn_path_fail_t fail;
        mqvpn_platform_reason_t reason;
        int code;
        const char *message;
    } rows[] = {
        {MQVPN_PATH_FAIL_NONE, MQVPN_PLATFORM_REASON_UNKNOWN, 0, ""},
        {MQVPN_PATH_FAIL_NO_ANSWER, MQVPN_PLATFORM_REASON_UNKNOWN, 1004,
         "no answer from the server on this path"},
        {MQVPN_PATH_FAIL_SEND, MQVPN_PLATFORM_REASON_UNKNOWN, 1016,
         "could not send on this interface"},
        {MQVPN_PATH_FAIL_DROPPED, MQVPN_PLATFORM_REASON_ADMIN_DOWN, 1016,
         "interface is down"},
        {MQVPN_PATH_FAIL_DROPPED, MQVPN_PLATFORM_REASON_CARRIER_LOST, 1016,
         "interface lost its link"},
        {MQVPN_PATH_FAIL_DROPPED, MQVPN_PLATFORM_REASON_ADDR_REMOVED, 1016,
         "interface lost its address"},
        {MQVPN_PATH_FAIL_DROPPED, MQVPN_PLATFORM_REASON_RTM_DELLINK, 1016,
         "interface was removed"},
        {MQVPN_PATH_FAIL_DROPPED, MQVPN_PLATFORM_REASON_UNKNOWN, 1016,
         "interface is not usable"},
        {MQVPN_PATH_FAIL_DROPPED, (mqvpn_platform_reason_t)99, 1016,
         "interface is not usable"},
    };
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        mgmt_path_error_t e;
        memset(&e, 0x55, sizeof(e));
        mgmt_prov_path_error_from(rows[i].fail, rows[i].reason, &e);
        if (e.code != rows[i].code || strcmp(e.message, rows[i].message) != 0) {
            fprintf(stderr, "FAIL row %zu: got %d \"%.96s\"\n", i, e.code, e.message);
            g_failed++;
        }
    }
}

/* The session message of a handshake that stalled on a path with this cause. */
static void
test_timeout_text(void)
{
    CHECK(strcmp(mgmt_prov_timeout_text(MQVPN_PATH_FAIL_NO_ANSWER,
                                        MQVPN_PLATFORM_REASON_UNKNOWN),
                 "handshake timed out: no answer from the server") == 0);
    CHECK(strcmp(
              mgmt_prov_timeout_text(MQVPN_PATH_FAIL_NONE, MQVPN_PLATFORM_REASON_UNKNOWN),
              "handshake timed out: no answer from the server") == 0);
    CHECK(strcmp(
              mgmt_prov_timeout_text(MQVPN_PATH_FAIL_SEND, MQVPN_PLATFORM_REASON_UNKNOWN),
              "handshake timed out: could not send on this interface") == 0);
    CHECK(strcmp(mgmt_prov_timeout_text(MQVPN_PATH_FAIL_DROPPED,
                                        MQVPN_PLATFORM_REASON_CARRIER_LOST),
                 "handshake timed out: interface lost its link") == 0);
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
    test_path_error_from();
    test_timeout_text();
    test_fail_reported();
    if (g_failed) {
        fprintf(stderr, "%d check(s) failed\n", g_failed);
        return 1;
    }
    puts("test_mgmt_provider_common: all passed");
    return 0;
}
