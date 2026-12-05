// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_config_parity.c — the config file layer (src/config.c) and the
 * library (src/mqvpn_config.c) must accept the same values and start from
 * the same defaults.
 *
 * Each range-checked key is probed at and around its boundaries through
 * every in-process entry point: the config file table (through the JSON file
 * loader, which shares the table and its checks with the INI loader), the
 * library setter, and the library JSON loader where it has the key. The test
 * fails when one layer accepts a value another rejects, or when a field both
 * structs have starts with different values. Reaches the built library
 * config through mqvpn_internal.h, as test_config_bridge.c does.
 */
#include "addr_pool.h"
#include "config.h"
#include "libmqvpn.h"
#include "log.h"
#include "mqvpn_config_rules.h"
#include "mqvpn_internal.h"
#include "mqvpn_sched_names.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

static void
check(int cond, const char *what, const char *key, long long v)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "FAIL [%s %s=%lld]\n", what, key, v);
    }
}

/* ---- int keys ---- */

typedef struct {
    const char *key;
    const char *file_json; /* one %ld: the value */
    size_t file_off;       /* int field of mqvpn_file_config_t */
    int (*set)(mqvpn_config_t *cfg, long v);
    size_t lib_off;       /* int field of mqvpn_config_t the setter writes */
    const char *lib_json; /* one %ld; NULL = the library JSON loader lacks the key */
    long probes[12];
    int n_probes;
} int_key_t;

static int
set_tun_mtu(mqvpn_config_t *c, long v)
{
    return mqvpn_config_set_tun_mtu(c, (int)v);
}

static int
set_path_mtu(mqvpn_config_t *c, long v)
{
    return mqvpn_config_set_path_mtu(c, (int)v);
}

static int
set_max_clients(mqvpn_config_t *c, long v)
{
    return mqvpn_config_set_max_clients(c, (int)v);
}

static int
set_reconnect_interval(mqvpn_config_t *c, long v)
{
    return mqvpn_config_set_reconnect(c, 1, (int)v);
}

/* The three deadline params are set as a group; the other two stay valid. */
static int
set_reinj_pct(mqvpn_config_t *c, long v)
{
    return mqvpn_config_set_reinjection_deadline_params(c, (int)v, 500, 20);
}

static int
set_reinj_hard(mqvpn_config_t *c, long v)
{
    return mqvpn_config_set_reinjection_deadline_params(c, 110, (int)v, 20);
}

static int
set_reinj_lower(mqvpn_config_t *c, long v)
{
    return mqvpn_config_set_reinjection_deadline_params(c, 110, 500, (int)v);
}

#define FOFF(f) offsetof(mqvpn_file_config_t, f)
#define LOFF(f) offsetof(mqvpn_config_t, f)
#define MTU_PROBES \
    {-1, 0, 1, MQVPN_MTU_MIN - 1, MQVPN_MTU_MIN, MQVPN_MTU_MAX, MQVPN_MTU_MAX + 1}, 7
#define MS_PROBES {-1, 0, 1, 2, 59999, 60000, 60001}, 7

/* No probe equals the key's default, so a rejected value that falls back to
 * the default cannot read as accepted. */
static const int_key_t int_keys[] = {
    {"mtu", "{\"mtu\":%ld}", FOFF(tun_mtu), set_tun_mtu, LOFF(tun_mtu), "{\"mtu\":%ld}",
     MTU_PROBES},
    {"tun_mtu (library JSON name)", "{\"mtu\":%ld}", FOFF(tun_mtu), set_tun_mtu,
     LOFF(tun_mtu), "{\"tun_mtu\":%ld}", MTU_PROBES},
    {"path_mtu", "{\"path_mtu\":%ld}", FOFF(path_mtu), set_path_mtu, LOFF(path_mtu),
     "{\"path_mtu\":%ld}", MTU_PROBES},
    {"max_clients",
     "{\"max_clients\":%ld}",
     FOFF(max_clients),
     set_max_clients,
     LOFF(max_clients),
     "{\"max_clients\":%ld}",
     {-1, 0, 1, 2, MQVPN_ADDR_POOL_MAX - 1, MQVPN_ADDR_POOL_MAX, MQVPN_ADDR_POOL_MAX + 1},
     7},
    /* mqvpn_config_load_json stores reconnect_interval_sec unchecked (the
     * client falls back when it reads it), so that loader is left out. */
    {"reconnect_interval",
     "{\"reconnect_interval\":%ld}",
     FOFF(reconnect_interval),
     set_reconnect_interval,
     LOFF(reconnect_interval_sec),
     NULL,
     {-2, -1, 0, 1, 2},
     5},
    {"reinjection_srtt_factor_pct",
     "{\"reinjection_srtt_factor_pct\":%ld}",
     FOFF(reinjection_srtt_factor_pct),
     set_reinj_pct,
     LOFF(reinj_srtt_factor_pct),
     "{\"reinjection_srtt_factor_pct\":%ld}",
     {-1, 0, 98, 99, 100, 101, 999, 1000, 1001},
     9},
    {"reinjection_hard_deadline_ms", "{\"reinjection_hard_deadline_ms\":%ld}",
     FOFF(reinjection_hard_deadline_ms), set_reinj_hard, LOFF(reinj_hard_deadline_ms),
     "{\"reinjection_hard_deadline_ms\":%ld}", MS_PROBES},
    {"reinjection_deadline_lower_bound_ms",
     "{\"reinjection_deadline_lower_bound_ms\":%ld}",
     FOFF(reinjection_deadline_lower_bound_ms), set_reinj_lower,
     LOFF(reinj_deadline_lower_bound_ms), "{\"reinjection_deadline_lower_bound_ms\":%ld}",
     MS_PROBES},
};

#define FILE_SENTINEL 4321 /* not a probe and not a default */

static int
file_accepts_int(const int_key_t *k, long v)
{
    char json[128];
    snprintf(json, sizeof(json), k->file_json, v);
    mqvpn_file_config_t f;
    mqvpn_config_defaults(&f);
    int *field = (int *)((char *)&f + k->file_off);
    *field = FILE_SENTINEL;
    return mqvpn_config_load_json_filecfg(&f, json) == 0 && *field == v;
}

/* Accepted = the call succeeded and stored v. The reconnect setter replaces
 * a bad interval instead of failing, so the stored value decides there. */
static int
lib_accepts_int(const int_key_t *k, long v, int use_json)
{
    mqvpn_config_t *c = mqvpn_config_new();
    if (!c) return -1;
    int rc;
    if (use_json) {
        char json[128];
        snprintf(json, sizeof(json), k->lib_json, v);
        rc = mqvpn_config_load_json(c, json);
    } else {
        rc = k->set(c, v);
    }
    int ok = rc == MQVPN_OK && *(int *)((char *)c + k->lib_off) == v;
    mqvpn_config_free(c);
    return ok;
}

static void
test_int_ranges_agree(void)
{
    for (size_t i = 0; i < sizeof(int_keys) / sizeof(int_keys[0]); i++) {
        const int_key_t *k = &int_keys[i];
        for (int j = 0; j < k->n_probes; j++) {
            long v = k->probes[j];
            int set_ok = lib_accepts_int(k, v, 0);
            check(file_accepts_int(k, v) == set_ok, "config file vs setter", k->key, v);
            if (k->lib_json)
                check(lib_accepts_int(k, v, 1) == set_ok, "library JSON vs setter",
                      k->key, v);
        }
    }
}

/* ---- u64 keys (a single upper bound) ---- */

static void
test_u64_ranges_agree(void)
{
    static const uint64_t path_id[] = {0,
                                       1,
                                       MQVPN_INIT_MAX_PATH_ID_MAX - 1,
                                       MQVPN_INIT_MAX_PATH_ID_MAX,
                                       MQVPN_INIT_MAX_PATH_ID_MAX + 1,
                                       UINT64_MAX};
    static const uint64_t rate[] = {0,
                                    1,
                                    MQVPN_RECV_RATE_LIMIT_MAX - 1,
                                    MQVPN_RECV_RATE_LIMIT_MAX,
                                    MQVPN_RECV_RATE_LIMIT_MAX + 1,
                                    UINT64_MAX};
    char json[128];

    for (size_t i = 0; i < sizeof(path_id) / sizeof(path_id[0]); i++) {
        unsigned long long v = path_id[i];
        mqvpn_file_config_t f;
        mqvpn_config_defaults(&f);
        f.init_max_path_id = 77;
        snprintf(json, sizeof(json), "{\"init_max_path_id\":%llu}", v);
        int file_ok =
            mqvpn_config_load_json_filecfg(&f, json) == 0 && f.init_max_path_id == v;

        mqvpn_config_t *c = mqvpn_config_new();
        int set_ok = mqvpn_config_set_init_max_path_id(c, v) == MQVPN_OK &&
                     c->init_max_path_id == v;
        mqvpn_config_free(c);

        c = mqvpn_config_new();
        int json_ok =
            mqvpn_config_load_json(c, json) == MQVPN_OK && c->init_max_path_id == v;
        mqvpn_config_free(c);

        check(file_ok == set_ok, "config file vs setter", "init_max_path_id",
              (long long)v);
        check(json_ok == set_ok, "library JSON vs setter", "init_max_path_id",
              (long long)v);
    }

    /* recv_rate_limit has no library JSON key. */
    for (size_t i = 0; i < sizeof(rate) / sizeof(rate[0]); i++) {
        unsigned long long v = rate[i];
        mqvpn_file_config_t f;
        mqvpn_config_defaults(&f);
        f.recv_rate_limit = 77;
        snprintf(json, sizeof(json), "{\"advanced\":{\"recv_rate_limit\":%llu}}", v);
        int file_ok =
            mqvpn_config_load_json_filecfg(&f, json) == 0 && f.recv_rate_limit == v;

        mqvpn_config_t *c = mqvpn_config_new();
        int set_ok =
            mqvpn_config_set_recv_rate_limit(c, v) == MQVPN_OK && c->recv_rate_limit == v;
        mqvpn_config_free(c);

        check(file_ok == set_ok, "config file vs setter", "recv_rate_limit",
              (long long)v);
    }
}

/* ---- defaults ---- */

/* The CLI's LogLevel names (src/main.c). */
static int
log_level_from_name(const char *s)
{
    static const char *names[] = {"debug", "info", "warn", "error"};
    static const mqvpn_log_level_t levels[] = {MQVPN_LOG_DEBUG, MQVPN_LOG_INFO,
                                               MQVPN_LOG_WARN, MQVPN_LOG_ERROR};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if (strcmp(s, names[i]) == 0) return (int)levels[i];
    return -1;
}

#define SAME(file_val, lib_val, name)                                     \
    check((long long)(file_val) == (long long)(lib_val), "default", name, \
          (long long)(file_val))

static void
test_defaults_agree(void)
{
    mqvpn_file_config_t f;
    mqvpn_config_defaults(&f);
    mqvpn_config_t *l = mqvpn_config_new();
    if (!l) {
        g_fail++;
        return;
    }

    SAME(mqvpn_sched_from_name(f.scheduler), l->scheduler, "scheduler");
    SAME(mqvpn_cc_from_name(f.cc), l->cc, "cc");
    SAME(mqvpn_reinj_from_name(f.reinjection), l->reinjection, "reinjection");
    /* The library stores 0 for these and applies the defaults when it builds
     * the connection settings (mqvpn_conn_settings.c). */
    SAME(l->reinj_srtt_factor_pct, 0, "library reinj_srtt_factor_pct");
    SAME(l->reinj_hard_deadline_ms, 0, "library reinj_hard_deadline_ms");
    SAME(l->reinj_deadline_lower_bound_ms, 0, "library reinj_deadline_lower_bound_ms");
    SAME(f.reinjection_srtt_factor_pct, MQVPN_REINJ_SRTT_FACTOR_PCT_DEFAULT,
         "reinj_srtt_factor_pct");
    SAME(f.reinjection_hard_deadline_ms, MQVPN_REINJ_HARD_DEADLINE_MS_DEFAULT,
         "reinj_hard_deadline_ms");
    SAME(f.reinjection_deadline_lower_bound_ms,
         MQVPN_REINJ_DEADLINE_LOWER_BOUND_MS_DEFAULT, "reinj_deadline_lower_bound_ms");
    SAME(log_level_from_name(f.log_level), l->log_level, "log_level");
    SAME(f.max_clients, l->max_clients, "max_clients");
    SAME(f.reconnect, l->reconnect_enable, "reconnect");
    SAME(f.reconnect_interval, l->reconnect_interval_sec, "reconnect_interval");
    SAME(f.kill_switch, l->killswitch_hint, "kill_switch");
    SAME(f.insecure, l->insecure, "insecure");
    SAME(f.allow_client_scheduler, l->allow_client_scheduler, "allow_client_scheduler");
    SAME(f.request_server_scheduler, l->request_server_scheduler,
         "request_server_scheduler");
    SAME(f.redundant, l->redundant, "redundant");
    SAME(f.redundant_dedup, l->redundant_dedup, "redundant_dedup");
    SAME(f.init_max_path_id, l->init_max_path_id, "init_max_path_id");
    SAME(f.bbr2_fast_convergence, l->bbr2_fast_convergence, "bbr2_fast_convergence");
    SAME(f.bbr2_rttvar_compensation, l->bbr2_rttvar_compensation,
         "bbr2_rttvar_compensation");
    SAME(f.tun_mtu, l->tun_mtu, "tun_mtu");
    SAME(f.path_mtu, l->path_mtu, "path_mtu");
    SAME(f.pmtud, l->pmtud, "pmtud");
    SAME(f.recv_rate_limit, l->recv_rate_limit, "recv_rate_limit");
    SAME(f.udp_gso, l->udp_gso, "udp_gso");
    char host[64];
    int port = -1;
    check(mqvpn_parse_host_port(f.listen, host, sizeof(host), &port) == 0 &&
              port == l->listen_port,
          "default", "listen port", port);
    check(memcmp(&f.reorder, &l->reorder, sizeof(f.reorder)) == 0, "default", "reorder",
          0);
    check(memcmp(&f.hybrid, &l->hybrid, sizeof(f.hybrid)) == 0, "default", "hybrid", 0);

    mqvpn_config_free(l);
}

int
main(void)
{
    /* Every rejected probe would print a warning. */
    mqvpn_log_set_level(MQVPN_LOG_ERROR);

    test_int_ranges_agree();
    test_u64_ranges_agree();
    test_defaults_agree();

    printf("test_config_parity: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
