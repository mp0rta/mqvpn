// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_config_bridge.c — parity test for the shared CLI→library config
 * bridge (mqvpn_platform_apply_client_config, src/platform/
 * client_config_bridge.c).
 *
 * The bridge replaced three per-platform copies of the same setter block.
 * This test pins the forwarding of every common field, so a knob added to
 * mqvpn_client_cfg_t but not to the bridge fails here instead of shipping
 * as a silently-dropped option (the Windows InitMaxPathId regression this
 * refactor descends from). Reaches the built config through
 * mqvpn_internal.h (links src/mqvpn_config.c, so the opaque struct is
 * visible) — same idiom as test_reorder_config.c.
 */
#include "libmqvpn.h"
#include "mqvpn_internal.h"
#include "vpn_client.h"
#include "mqvpn_config_rules.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define ASSERT_EQ_INT(a, b, msg)                                              \
    do {                                                                      \
        if ((long long)(a) == (long long)(b)) {                               \
            g_pass++;                                                         \
        } else {                                                              \
            g_fail++;                                                         \
            fprintf(stderr, "FAIL [%s]: %lld != %lld\n", msg, (long long)(a), \
                    (long long)(b));                                          \
        }                                                                     \
    } while (0)

#define ASSERT_EQ_STR(a, b, msg)                                             \
    do {                                                                     \
        if (strcmp((a), (b)) == 0) {                                         \
            g_pass++;                                                        \
        } else {                                                             \
            g_fail++;                                                        \
            fprintf(stderr, "FAIL [%s]: \"%s\" != \"%s\"\n", msg, (a), (b)); \
        }                                                                    \
    } while (0)

/* Every common field set to a distinctive non-default value. */
/* A zeroed cfg with the values main.c always fills: the bridge refuses a
 * cfg the library's setters reject, and 0 is not a valid deadline. */
static void
cfg_zero(mqvpn_client_cfg_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->reinj_srtt_factor_pct = MQVPN_REINJ_SRTT_FACTOR_PCT_DEFAULT;
    cfg->reinj_hard_deadline_ms = MQVPN_REINJ_HARD_DEADLINE_MS_DEFAULT;
    cfg->reinj_deadline_lower_bound_ms = MQVPN_REINJ_DEADLINE_LOWER_BOUND_MS_DEFAULT;
}

static void
test_all_fields_forwarded(void)
{
    mqvpn_client_cfg_t cfg;
    cfg_zero(&cfg);
    mqvpn_reorder_config_default(&cfg.reorder);
    mqvpn_hybrid_config_default(&cfg.hybrid);

    cfg.server_addr = "203.0.113.7";
    cfg.server_port = 4433;
    cfg.tls_server_name = "sni.example";
    cfg.auth_key = "k3y";
    cfg.insecure = 1;
    cfg.n_paths = 2;
    cfg.scheduler = 2; /* BACKUP_FEC */
    cfg.reconnect = 1;
    cfg.reconnect_interval = 7;
    cfg.kill_switch = 1;
    cfg.log_level = (int)MQVPN_LOG_WARN;
    cfg.cc = 1;
    cfg.reinjection = 1;
    cfg.reinj_srtt_factor_pct = 111;
    cfg.reinj_hard_deadline_ms = 502;
    cfg.reinj_deadline_lower_bound_ms = 21;
    cfg.redundant = 1;
    cfg.redundant_dedup = 0; /* library default is 1 */
    cfg.redundant_ports[0] = 4200;
    cfg.n_redundant_ports = 1;
    cfg.init_max_path_id = 17;
    cfg.bbr2_fast_convergence = 0;    /* library default is 1 */
    cfg.bbr2_rttvar_compensation = 0; /* library default is 1 */
    cfg.tun_mtu = 1400;
    cfg.path_mtu = 1492;
    cfg.pmtud = 1;
    cfg.reorder.max_wait_ms = 33; /* spot-check: apply_reorder ran */
    cfg.hybrid.enabled = 1;       /* spot-check: apply_hybrid ran */
    cfg.hybrid.tcp_max_flows = 77;
    cfg.recv_rate_limit = 123456;
    cfg.udp_gso = 0; /* platform-only knob: must NOT be bridged */

    mqvpn_config_t *lc = mqvpn_config_new();
    if (!lc) {
        g_fail++;
        fprintf(stderr, "FAIL: mqvpn_config_new\n");
        return;
    }
    ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg), MQVPN_OK, "bridge rc");

    ASSERT_EQ_STR(lc->server_host, "203.0.113.7", "server_host");
    ASSERT_EQ_INT(lc->server_port, 4433, "server_port");
    ASSERT_EQ_STR(lc->tls_server_name, "sni.example", "tls_server_name");
    ASSERT_EQ_STR(lc->auth_key, "k3y", "auth_key");
    ASSERT_EQ_INT(lc->insecure, 1, "insecure");
    ASSERT_EQ_INT(lc->multipath, 1, "multipath (n_paths=2)");
    ASSERT_EQ_INT(lc->reconnect_enable, 1, "reconnect_enable");
    ASSERT_EQ_INT(lc->reconnect_interval_sec, 7, "reconnect_interval_sec");
    ASSERT_EQ_INT(lc->killswitch_hint, 1, "killswitch_hint");
    ASSERT_EQ_INT(lc->log_level, MQVPN_LOG_WARN, "log_level");
    ASSERT_EQ_INT(lc->scheduler, MQVPN_SCHED_BACKUP_FEC, "scheduler map 2");
    ASSERT_EQ_INT(lc->cc, 1, "cc");
    ASSERT_EQ_INT(lc->reinjection, 1, "reinjection");
    ASSERT_EQ_INT(lc->reinj_srtt_factor_pct, 111, "reinj_srtt_factor_pct");
    ASSERT_EQ_INT(lc->reinj_hard_deadline_ms, 502, "reinj_hard_deadline_ms");
    ASSERT_EQ_INT(lc->reinj_deadline_lower_bound_ms, 21, "reinj_deadline_lower_bound_ms");
    ASSERT_EQ_INT(lc->redundant, 1, "redundant");
    ASSERT_EQ_INT(lc->redundant_dedup, 0, "redundant_dedup");
    ASSERT_EQ_INT(lc->n_redundant_ports, 1, "n_redundant_ports");
    ASSERT_EQ_INT(lc->redundant_ports[0], 4200, "redundant_ports[0]");
    ASSERT_EQ_INT(lc->init_max_path_id, 17, "init_max_path_id");
    ASSERT_EQ_INT(lc->bbr2_fast_convergence, 0, "bbr2_fast_convergence");
    ASSERT_EQ_INT(lc->bbr2_rttvar_compensation, 0, "bbr2_rttvar_compensation");
    ASSERT_EQ_INT(lc->tun_mtu, 1400, "tun_mtu");
    ASSERT_EQ_INT(lc->path_mtu, 1492, "path_mtu");
    ASSERT_EQ_INT(lc->pmtud, 1, "pmtud");
    ASSERT_EQ_INT(lc->reorder.mode, cfg.reorder.mode, "reorder.mode bridged");
    ASSERT_EQ_INT(lc->reorder.max_wait_ms, 33, "reorder.max_wait_ms bridged");
    ASSERT_EQ_INT(lc->hybrid.enabled, 1, "hybrid.enabled bridged");
    ASSERT_EQ_INT(lc->hybrid.tcp_max_flows, 77, "hybrid.tcp_max_flows bridged");
    ASSERT_EQ_INT(lc->recv_rate_limit, 123456, "recv_rate_limit");
    /* udp_gso stays at the library default (1) — the bridge must not touch
     * it even though cfg.udp_gso is 0 (Linux-only knob, set at call site). */
    ASSERT_EQ_INT(lc->udp_gso, 1, "udp_gso NOT bridged");

    mqvpn_config_free(lc);
}

/* Default/edge mappings: single path, interval fallback, NULL strings,
 * unknown scheduler, recv_rate_limit=0 left untouched. */
static void
test_defaults_and_fallbacks(void)
{
    mqvpn_client_cfg_t cfg;
    cfg_zero(&cfg);
    mqvpn_reorder_config_default(&cfg.reorder);
    mqvpn_hybrid_config_default(&cfg.hybrid);

    cfg.server_addr = "198.51.100.9";
    cfg.server_port = 443;
    cfg.n_paths = 1;    /* → multipath 0 */
    cfg.scheduler = 99; /* unknown → the setter refuses it */
    cfg.reconnect = 1;
    cfg.reconnect_interval = 0; /* → default 5 */

    mqvpn_config_t *lc = mqvpn_config_new();
    if (!lc) {
        g_fail++;
        fprintf(stderr, "FAIL: mqvpn_config_new\n");
        return;
    }
    uint64_t rrl_default = lc->recv_rate_limit;
    ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg), MQVPN_ERR_INVALID_ARG,
                  "unknown scheduler: the bridge reports it");

    ASSERT_EQ_INT(lc->multipath, 0, "multipath (n_paths=1)");
    ASSERT_EQ_INT(lc->scheduler, MQVPN_SCHED_WLB, "unknown scheduler keeps the default");
    ASSERT_EQ_INT(lc->reconnect_interval_sec, 5, "reconnect interval default 5");
    ASSERT_EQ_INT(lc->tls_server_name[0], '\0', "tls_server_name NULL → unset");
    ASSERT_EQ_INT(lc->auth_key[0], '\0', "auth_key NULL → unset");
    ASSERT_EQ_INT(lc->recv_rate_limit, rrl_default, "recv_rate_limit 0 → untouched");

    /* remaining scheduler codepoints */
    cfg.scheduler = 1;
    ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg), MQVPN_OK, "bridge rc");
    ASSERT_EQ_INT(lc->scheduler, MQVPN_SCHED_WLB, "scheduler map 1");
    cfg.scheduler = 3;
    ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg), MQVPN_OK, "bridge rc");
    ASSERT_EQ_INT(lc->scheduler, MQVPN_SCHED_WLB_UDP_PIN, "scheduler map 3");
    cfg.scheduler = 0;
    ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg), MQVPN_OK, "bridge rc");
    ASSERT_EQ_INT(lc->scheduler, MQVPN_SCHED_MINRTT, "scheduler map 0");

    mqvpn_config_free(lc);
}

static void
test_pin(void)
{
    static const char good[] = "I7FvtHlDziB1xdZGyn_LS3mEDKTQoCGvgGp4_4HRzvM";
    mqvpn_client_cfg_t cfg;
    cfg_zero(&cfg);
    cfg.server_addr = "203.0.113.7";
    cfg.server_port = 4433;
    cfg.scheduler = 1;
    mqvpn_config_t *lc = mqvpn_config_new();
    if (!lc) {
        g_fail++;
        return;
    }
    ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg), MQVPN_OK, "pin NULL rc");
    ASSERT_EQ_INT(lc->has_server_pin, 0, "pin NULL: unpinned");

    cfg.server_pin = good;
    ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg), MQVPN_OK, "pin good rc");
    ASSERT_EQ_INT(lc->has_server_pin, 1, "pin good stored");
    mqvpn_config_free(lc);

    lc = mqvpn_config_new();
    cfg.server_pin = "abc";
    ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg), MQVPN_ERR_INVALID_ARG,
                  "pin bad rc");
    ASSERT_EQ_INT(lc->has_server_pin, 0, "pin bad: not stored");
    mqvpn_config_free(lc);
}

/* Every checked setter: one value the library refuses must come back as an
 * error, so a setter dropped from the bridge's checks fails here. */
static void
test_each_refusal_reported(void)
{
    for (int i = 0;; i++) {
        mqvpn_client_cfg_t cfg;
        cfg_zero(&cfg);
        cfg.server_addr = "203.0.113.7";
        cfg.server_port = 4433;
        cfg.scheduler = 1;
        const char *what;
        switch (i) {
        case 0: what = "cc", cfg.cc = 99; break;
        case 1: what = "reinjection", cfg.reinjection = 99; break;
        case 2: what = "reinj deadline", cfg.reinj_hard_deadline_ms = 0; break;
        case 3: what = "init_max_path_id", cfg.init_max_path_id = 100000; break;
        case 4: what = "tun_mtu", cfg.tun_mtu = 100; break;
        case 5: what = "path_mtu", cfg.path_mtu = 100; break;
        case 6: what = "recv_rate_limit", cfg.recv_rate_limit = UINT64_MAX; break;
        case 7:
            what = "redundant ports", cfg.redundant = 1, cfg.n_redundant_ports = 1;
            break;
        default: return;
        }
        mqvpn_config_t *lc = mqvpn_config_new();
        ASSERT_EQ_INT(mqvpn_platform_apply_client_config(lc, &cfg) != MQVPN_OK, 1, what);
        mqvpn_config_free(lc);
    }
}

int
main(void)
{
    test_all_fields_forwarded();
    test_defaults_and_fallbacks();
    test_pin();
    test_each_refusal_reported();
    printf("test_config_bridge: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
