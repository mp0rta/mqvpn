// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#undef NDEBUG
#include "mgmt_obs.h"

#include <stddef.h>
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
    CHECK(o.connected_mono_ms == 1000);
    CHECK(o.reconnect_count == 0);
    CHECK(o.established_once == 1);
}

static void
test_reconnect_cycle(void)
{
    mgmt_obs_t o;
    mqvpn_tunnel_info_t ti = info_with_scheduler();
    memset(&o, 0, sizeof(o));
    to_established(&o, MQVPN_STATE_CONNECTING, 1000);
    mgmt_obs_on_tunnel_info(&o, &ti);
    CHECK(o.has_server_scheduler == 1 && o.server_scheduler == MQVPN_SCHED_WLB);

    mgmt_obs_on_state(&o, MQVPN_STATE_ESTABLISHED, MQVPN_STATE_RECONNECTING, 2000, 2000);
    CHECK(o.has_server_scheduler == 0);
    mgmt_obs_on_closed(&o, MQVPN_ERR_CLOSED);
    mgmt_obs_on_reconnect_scheduled(&o, 5, 2000, 2000);
    CHECK(o.connected_mono_ms == 0);
    CHECK(o.last_error_code == MQVPN_ERR_CLOSED);
    CHECK(o.next_retry_mono_ms == 7000);

    mgmt_obs_on_state(&o, MQVPN_STATE_RECONNECTING, MQVPN_STATE_CONNECTING, 7000, 7000);
    CHECK(o.next_retry_mono_ms == 0);
    CHECK(o.last_error_code == MQVPN_ERR_CLOSED);

    to_established(&o, MQVPN_STATE_CONNECTING, 8000);
    CHECK(o.reconnect_count == 1);
    CHECK(o.last_error_code == 0);
    CHECK(o.connected_mono_ms == 8000);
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
    CHECK(o.reconnect_count == 0);
    CHECK(o.established_once == 0);
}

static void
test_closed_ok_ignored(void)
{
    mgmt_obs_t o;
    memset(&o, 0, sizeof(o));
    o.last_error_code = MQVPN_ERR_CLOSED;
    mgmt_obs_on_closed(&o, MQVPN_OK);
    CHECK(o.last_error_code == MQVPN_ERR_CLOSED);
}

static void
test_tunnel_info_old_struct(void)
{
    mgmt_obs_t o;
    mqvpn_tunnel_info_t ti = info_with_scheduler();
    memset(&o, 0, sizeof(o));
    o.has_server_scheduler = 1;
    ti.struct_size = offsetof(mqvpn_tunnel_info_t, has_server_scheduler);
    mgmt_obs_on_tunnel_info(&o, &ti);
    CHECK(o.has_server_scheduler == 0);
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
    if (g_failed) {
        fprintf(stderr, "%d check(s) failed\n", g_failed);
        return 1;
    }
    puts("test_mgmt_obs: all passed");
    return 0;
}
