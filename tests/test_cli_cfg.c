// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_cli_cfg.c — every scalar key in the config descriptor table reaches the
 * cfg the CLI hands to the platform.
 *
 * For each row of cfg_keys[] (src/config.c) the test sets that one key to a
 * value other than its default, runs main()'s steps after the config file is
 * loaded (src/main.c) for `--mode client` and `--mode server`, and compares the
 * cfg each platform entry point receives with the one the base config gives.
 * A key the cfg builders forget changes neither cfg and fails here instead of
 * being dropped silently. Both units are included so the test reaches their
 * file-local table and functions; the platform entry points are defined below.
 *
 * The from_json_* cases check the settings of one session built from a JSON
 * object (client_cfg_from_json in src/main.c).
 */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/config.c"
#define main mqvpn_cli_main /* the test has its own main() */
#include "../src/main.c"
#undef main

/* Keys that only one side's cfg carries; every other key must reach both. */
static const char *const client_only[] = {
    "server_addr",
    "tls_server_name",
    "insecure",
    "pin",
    "kill_switch",
    "manage_routes",
    "reconnect",
    "reconnect_interval",
    "redundant",
    "request_server_scheduler",
    "recv_rate_limit",
    "client_mgmt_enabled",
    "client_mgmt_persistent",
    "client_mgmt_endpoint",
    "client_mgmt_socket_mode",
    "client_mgmt_socket_group",
};
static const char *const server_only[] = {
    "listen",   "subnet",      "subnet6",        "cert_file",
    "key_file", "max_clients", "control_listen", "allow_client_scheduler",
};

/* String keys whose value has a syntax; any other string key gets "other". */
static const struct {
    const char *key, *value;
} str_values[] = {
    {"listen", "192.0.2.9:8443"},
    {"server_addr", "192.0.2.9:4433"},
    {"control_listen", "127.0.0.2:9091"},
    {"log_level", "debug"},
    {"client_mgmt_socket_mode", "0600"},
    {"scheduler", "minrtt"},
    {"cc", "cubic"},
    {"reinjection", "deadline"},
    {"tcp", "raw"},
    {"pin", "I7FvtHlDziB1xdZGyn_LS3mEDKTQoCGvgGp4_4HRzvM"},
};

/* The fields of a cfg struct: strings are compared by content, the rest by
 * their bytes. A new cfg field must be listed, or the keys that reach only it
 * fail as "does not reach". */
struct field {
    const char *name;
    size_t off, size;
    int strings; /* 1 = const char * or an array of them */
};
#define FIELD(T, kind, x)                             \
    {                                                 \
        #x, offsetof(T, x), sizeof(((T *)0)->x), kind \
    }
#define CS(x) FIELD(mqvpn_client_cfg_t, 1, x)
#define CN(x) FIELD(mqvpn_client_cfg_t, 0, x)
#define SS(x) FIELD(mqvpn_server_cfg_t, 1, x)
#define SN(x) FIELD(mqvpn_server_cfg_t, 0, x)

static const struct field client_fields[] = {
    CN(client_mgmt_enabled),
    CN(client_mgmt_persistent),
    CS(client_mgmt_endpoint),
    CN(client_mgmt_socket_mode),
    CS(client_mgmt_socket_group),
    CS(server_addr),
    CN(server_port),
    CS(tls_server_name),
    CS(tun_name),
    CN(insecure),
    CS(server_pin),
    CN(log_level),
    CS(path_ifaces),
    CN(path_backup),
    CN(n_paths),
    CN(request_server_scheduler),
    CN(scheduler),
    CS(auth_key),
    CS(dns_servers),
    CN(n_dns),
    CN(reconnect),
    CN(reconnect_interval),
    CN(kill_switch),
    CN(manage_routes),
    CN(init_max_path_id),
    CN(bbr2_fast_convergence),
    CN(bbr2_rttvar_compensation),
    CN(tun_mtu),
    CN(path_mtu),
    CN(pmtud),
    CN(cc),
    CN(reinjection),
    CN(reinj_srtt_factor_pct),
    CN(reinj_hard_deadline_ms),
    CN(reinj_deadline_lower_bound_ms),
    CN(redundant),
    CN(redundant_dedup),
    CN(redundant_ports),
    CN(n_redundant_ports),
    CN(reorder),
    CN(hybrid),
    CN(recv_rate_limit),
    CN(udp_gso),
    CN(udp_gro),
    CN(tun_offload),
    CN(tun_gro),
};
static const struct field server_fields[] = {
    SS(listen_addr),
    SN(listen_port),
    SS(subnet),
    SS(subnet6),
    SS(tun_name),
    SS(cert_file),
    SS(key_file),
    SN(log_level),
    SN(allow_client_scheduler),
    SN(scheduler),
    SS(auth_key),
    SS(user_names),
    SS(user_keys),
    SS(user_ips),
    SN(n_users),
    SN(max_clients),
    SS(control_addr),
    SN(control_port),
    SN(init_max_path_id),
    SN(bbr2_fast_convergence),
    SN(bbr2_rttvar_compensation),
    SN(tun_mtu),
    SN(path_mtu),
    SN(pmtud),
    SN(cc),
    SN(reinjection),
    SN(reinj_srtt_factor_pct),
    SN(reinj_hard_deadline_ms),
    SN(reinj_deadline_lower_bound_ms),
    SN(redundant_dedup),
    SN(reorder),
    SN(hybrid),
    SN(udp_gso),
    SN(udp_gro),
    SN(tun_offload),
    SN(tun_gro),
};

static int g_fail;
static char *g_dump; /* the cfg the last platform entry point received */

static int
listed(const char *const *list, size_t n, const char *key)
{
    for (size_t i = 0; i < n; i++)
        if (strcmp(list[i], key) == 0) return 1;
    return 0;
}

static char *
dump(const void *cfg, const struct field *fields, size_t n)
{
    char *buf = NULL;
    size_t len;
    FILE *m = open_memstream(&buf, &len);
    assert(m);
    for (size_t i = 0; i < n; i++) {
        const unsigned char *p = (const unsigned char *)cfg + fields[i].off;
        fprintf(m, "%s=", fields[i].name);
        if (fields[i].strings) {
            for (size_t j = 0; j < fields[i].size / sizeof(char *); j++) {
                const char *s;
                memcpy(&s, p + j * sizeof(s), sizeof(s));
                fprintf(m, "%s,", s ? s : "(null)");
            }
        } else {
            for (size_t j = 0; j < fields[i].size; j++)
                fprintf(m, "%02x", p[j]);
        }
        fputc('\n', m);
    }
    fclose(m);
    return buf;
}

int
linux_platform_run_client(const mqvpn_client_cfg_t *cfg,
                          const mqvpn_client_cfg_source_t *src)
{
    assert(src == &k_cfg_source);
    g_dump = dump(cfg, client_fields, sizeof(client_fields) / sizeof(client_fields[0]));
    return 0;
}

int
linux_platform_run_server(const mqvpn_server_cfg_t *cfg)
{
    g_dump = dump(cfg, server_fields, sizeof(server_fields) / sizeof(server_fields[0]));
    return 0;
}

/* main.c also calls these; this test never reaches them. */
int
run_status(const char *addr, int port)
{
    (void)addr, (void)port;
    abort();
}

int
show_link_run(const char *listen_host, int listen_port, const char *cert_path,
              const char *auth_key, const char *host_override, FILE *out)
{
    (void)listen_host, (void)listen_port, (void)cert_path, (void)auth_key;
    (void)host_override, (void)out;
    abort();
}

/* main()'s steps after the config file is loaded, for `mqvpn --mode MODE`.
 * Returns the dump of the cfg the platform received (the caller frees it). */
static char *
run_mode(const mqvpn_file_config_t *f, const char *mode)
{
    char *argv[] = {"mqvpn", "--mode", (char *)mode, NULL};
    struct cli_args cli;
    struct eff_settings eff;
    char err[512];
    optind = 0; /* glibc: start a new scan */
    assert(parse_args(3, argv, &cli) < 0);
    assert(merge_settings(&cli, f, &eff, err, sizeof(err)) == 0);
    assert(pick_mode(&cli, f, &eff) == 0);
    assert(resolve_names(f, &eff, err, sizeof(err)) == 0);
    g_dump = NULL;
    int rc =
        strcmp(mode, "client") == 0 ? run_client(&cli, f, &eff) : run_server(f, &eff);
    assert(rc == 0 && g_dump);
    return g_dump;
}

/* The defaults, plus what each mode needs to start. [ClientManagement]
 * Enabled is on so the row that turns Persistent on also starts. */
static void
base_config(mqvpn_file_config_t *f)
{
    mqvpn_config_defaults(f);
    snprintf(f->server_addr, sizeof(f->server_addr), "192.0.2.1:443");
    snprintf(f->auth_key, sizeof(f->auth_key), "base-key");
    f->client_mgmt_enabled = 1;
}

/* Runs `mqvpn --mode client` like run_mode() and returns run_client()'s exit
 * code; *dumped is the cfg the platform received, or NULL if it was not
 * reached (the caller frees it). */
static int
run_client_rc(const mqvpn_file_config_t *f, char **dumped)
{
    char *argv[] = {"mqvpn", "--mode", "client", NULL};
    struct cli_args cli;
    struct eff_settings eff;
    char err[512];
    optind = 0;
    assert(parse_args(3, argv, &cli) < 0);
    assert(merge_settings(&cli, f, &eff, err, sizeof(err)) == 0);
    assert(pick_mode(&cli, f, &eff) == 0);
    assert(resolve_names(f, &eff, err, sizeof(err)) == 0);
    g_dump = NULL;
    int rc = run_client(&cli, f, &eff);
    *dumped = g_dump;
    return rc;
}

/* Persistent needs Enabled: without it the client refuses to start. */
static void
test_persistent_requires_enabled(void)
{
    mqvpn_file_config_t f;
    base_config(&f);
    f.client_mgmt_enabled = 0;
    f.client_mgmt_persistent = 1;
    char *d;
    if (run_client_rc(&f, &d) != 1 || d) {
        fprintf(stderr, "FAIL persistent_requires_enabled: the client started\n");
        g_fail++;
    }
    free(d);
}

/* A persistent client starts without a server: the platform gets "" and 0. */
static void
test_persistent_without_server(void)
{
    mqvpn_file_config_t f;
    base_config(&f);
    f.server_addr[0] = '\0';
    f.client_mgmt_persistent = 1;
    char *d;
    int rc = run_client_rc(&f, &d);
    if (rc != 0 || !d || !strstr(d, "\nserver_addr=,\n") ||
        !strstr(d, "\nserver_port=00000000\n")) {
        fprintf(stderr, "FAIL persistent_without_server: rc=%d cfg=\n%s\n", rc,
                d ? d : "(not reached)");
        g_fail++;
    }
    free(d);
}

/* Stores a valid value other than the current one into the field of row d. */
static void
set_other_value(mqvpn_file_config_t *f, const cfg_key_desc_t *d, const char *key)
{
    const char *str = "other";
    for (size_t i = 0; i < sizeof(str_values) / sizeof(str_values[0]); i++)
        if (strcmp(str_values[i].key, key) == 0) str = str_values[i].value;

    const char *field = (const char *)f + d->offset;
    int v = 0;
    unsigned long long u = 0;
    uint16_t u16;
    uint32_t u32;
    switch (d->type) {
    case CFGK_BOOL: v = !*(const int *)field; break;
    case CFGK_INT:
        for (v = *(const int *)field + 1; d->int_ok && !d->int_ok(v); v++)
            assert(v < 1000000);
        break;
    case CFGK_U16:
        memcpy(&u16, field, sizeof(u16));
        u = u16;
        break;
    case CFGK_U32:
        memcpy(&u32, field, sizeof(u32));
        u = u32;
        break;
    case CFGK_U64: memcpy(&u, field, sizeof(u)); break;
    default: break; /* the value is str */
    }
    if (d->type == CFGK_U16 || d->type == CFGK_U32 || d->type == CFGK_U64)
        u = u < d->max ? u + 1 : u - 1;
    if (cfg_key_store(f, d, str, v, u) != 0) {
        fprintf(stderr, "FAIL [%s]: cannot store a test value\n", key);
        g_fail++;
    }
}

/* ---- one session's settings from a JSON object ---- */

#define KEY "S3cr3tK3y-value"
#define PIN "I7FvtHlDziB1xdZGyn_LS3mEDKTQoCGvgGp4_4HRzvM"

static void
fail(const char *name, const char *why)
{
    fprintf(stderr, "FAIL %s: %s\n", name, why);
    g_fail++;
}

/* The startup cfg's process keys as the defaults give them. */
static mqvpn_client_cfg_t
default_startup(void)
{
    return (mqvpn_client_cfg_t){
        .log_level = MQVPN_LOG_INFO,
        .client_mgmt_endpoint = "",
        .client_mgmt_socket_mode = 0660,
        .client_mgmt_socket_group = "",
    };
}

static char *
dump_client(const mqvpn_client_cfg_t *cfg)
{
    return dump(cfg, client_fields, sizeof(client_fields) / sizeof(client_fields[0]));
}

/* from_json for json; *err is set on failure. Returns the rc. */
static int
from_json(const char *json, const mqvpn_client_cfg_t *startup, mqvpn_client_cfg_t **out,
          char *err, size_t errlen)
{
    mqvpn_client_cfg_t def = default_startup();
    err[0] = '\0';
    *out = NULL;
    return k_cfg_source.from_json(json, startup ? startup : &def, out, err, errlen);
}

static void
test_from_json_minimal(void)
{
    const char *json = "{\"server_addr\":\"vpn.example.com:443\",\"auth_key\":\"k\"}";
    char path[] = "/tmp/test_cli_cfg_XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    assert(write(fd, json, strlen(json)) == (ssize_t)strlen(json));
    close(fd);
    mqvpn_file_config_t f;
    mqvpn_config_defaults(&f);
    assert(mqvpn_config_load(&f, path) == 0);
    unlink(path);
    char *want = run_mode(&f, "client");

    mqvpn_client_cfg_t *cfg;
    char err[256];
    if (from_json(json, NULL, &cfg, err, sizeof(err)) != 0) {
        fail("from_json_minimal", err);
        free(want);
        return;
    }
    char *got = dump_client(cfg);
    if (strcmp(cfg->server_addr, "vpn.example.com") != 0 || cfg->server_port != 443)
        fail("from_json_minimal", "server address");
    if (cfg->scheduler != MQVPN_SCHED_WLB) fail("from_json_minimal", "scheduler");
    if (strcmp(got, want) != 0) {
        fprintf(stderr, "from_json:\n%s\n--config:\n%s\n", got, want);
        fail("from_json_minimal", "differs from the cfg --config gives");
    }
    free(got);
    free(want);
    k_cfg_source.release(cfg);
}

static void
test_from_json_non_default_names(void)
{
    mqvpn_client_cfg_t *cfg;
    char err[256];
    if (from_json("{\"server_addr\":\"h:1\",\"scheduler\":\"minrtt\",\"cc\":\"bbr\","
                  "\"redundant\":true,\"redundant_ports\":\"4200,9000\"}",
                  NULL, &cfg, err, sizeof(err)) != 0) {
        fail("from_json_non_default_names", err);
        return;
    }
    if (cfg->scheduler != MQVPN_SCHED_MINRTT || cfg->cc != MQVPN_CC_BBR ||
        !cfg->redundant || cfg->n_redundant_ports != 2 ||
        cfg->redundant_ports[0] != 4200 || cfg->redundant_ports[1] != 9000)
        fail("from_json_non_default_names", "values");
    k_cfg_source.release(cfg);
}

/* Each json fails; err is non-empty, holds needle (if any) and never the key. */
static void
expect_fail(const char *name, const char *json, const char *needle)
{
    mqvpn_client_cfg_t *cfg;
    char err[256];
    int rc = from_json(json, NULL, &cfg, err, sizeof(err));
    if (rc != -1 || cfg) {
        fail(name, "accepted");
        if (cfg) k_cfg_source.release(cfg);
        return;
    }
    if (!err[0]) fail(name, "empty err");
    if (needle && !strstr(err, needle)) {
        fprintf(stderr, "  err: %s (wanted %s)\n", err, needle);
        fail(name, "err lacks the expected word");
    }
    if (strstr(err, KEY)) fail(name, "err holds the auth key");
}

static void
test_from_json_failures(void)
{
    expect_fail("from_json_bad_names scheduler",
                "{\"server_addr\":\"h:1\",\"auth_key\":\"" KEY
                "\",\"scheduler\":\"nope\"}",
                NULL);
    expect_fail("from_json_bad_names cc",
                "{\"server_addr\":\"h:1\",\"auth_key\":\"" KEY "\",\"cc\":\"nope\"}",
                NULL);
    expect_fail("from_json_mode_server_rejected",
                "{\"server_addr\":\"h:1\",\"auth_key\":\"" KEY "\",\"mode\":\"server\"}",
                NULL);
    expect_fail("from_json_mode_server_rejected listen",
                "{\"server_addr\":\"h:1\",\"auth_key\":\"" KEY
                "\",\"listen\":\"0.0.0.0:443\"}",
                NULL);
    expect_fail("from_json_no_server", "{}", "server");
    expect_fail("from_json_no_server key", "{\"auth_key\":\"" KEY "\"}", "server");
    expect_fail("from_json_bad_hostport",
                "{\"server_addr\":\"nohost\",\"auth_key\":\"" KEY "\"}", NULL);
    expect_fail("from_json_pin_with_insecure",
                "{\"server_addr\":\"h:1\",\"auth_key\":\"" KEY
                "\",\"insecure\":true,\"pin\":\"" PIN "\"}",
                "pin");
    expect_fail("from_json_not_json", "{", "invalid JSON");
    expect_fail("from_json_not_json key", "{\"auth_key\":\"" KEY "\"", "invalid JSON");
    expect_fail("from_json_bad_bool",
                "{\"server_addr\":\"h:1\",\"auth_key\":\"" KEY "\",\"insecure\":\"" KEY
                "\"}",
                NULL);
    expect_fail("from_json_bad_redundant_ports",
                "{\"server_addr\":\"h:1\",\"auth_key\":\"" KEY
                "\",\"redundant\":true,\"redundant_ports\":\"x\"}",
                NULL);
}

/* The Windows rule, run on every OS through its paths_required argument. */
static void
test_session_paths_required(void)
{
    struct eff_settings eff;
    char err[256] = "";
    memset(&eff, 0, sizeof(eff));
    if (check_session_paths(&eff, 1, err, sizeof(err)) != -1 || !strstr(err, "paths"))
        fail("session_paths_required none", err);
    if (check_session_paths(&eff, 0, err, sizeof(err)) != 0)
        fail("session_paths_required not required", "refused");
    eff.n_paths = 1;
    if (check_session_paths(&eff, 1, err, sizeof(err)) != 0)
        fail("session_paths_required one", "refused");
}

static void
test_from_json_mode_client_ok(void)
{
    mqvpn_client_cfg_t *cfg;
    char err[256];
    if (from_json("{\"server_addr\":\"h:1\",\"mode\":\"client\"}", NULL, &cfg, err,
                  sizeof(err)) != 0) {
        fail("from_json_mode_client_ok", err);
        return;
    }
    k_cfg_source.release(cfg);
}

static void
test_from_json_unknown_key_ignored(void)
{
    mqvpn_client_cfg_t *cfg;
    char err[256];
    if (from_json("{\"server_addr\":\"h:1\",\"no_such_key\":1}", NULL, &cfg, err,
                  sizeof(err)) != 0) {
        fail("from_json_unknown_key_ignored", err);
        return;
    }
    k_cfg_source.release(cfg);
}

struct sink_rec {
    int n_wrn, n_inf;
};

static void
rec_sink(mqvpn_log_level_t level, const char *msg, void *ctx)
{
    struct sink_rec *r = ctx;
    (void)msg;
    if (level == MQVPN_LOG_WARN) r->n_wrn++;
    if (level == MQVPN_LOG_INFO) r->n_inf++;
}

static void
test_from_json_does_not_touch_log_level(void)
{
    struct sink_rec r = {0};
    mqvpn_log_fn old_fn;
    void *old_ctx;
    mqvpn_log_swap_sink(rec_sink, &r, &old_fn, &old_ctx);
    mqvpn_log_set_level(MQVPN_LOG_WARN);
    mqvpn_client_cfg_t *cfg;
    char err[256];
    int rc = from_json("{\"server_addr\":\"h:1\",\"log_level\":\"error\"}", NULL, &cfg,
                       err, sizeof(err));
    if (rc == 0) k_cfg_source.release(cfg);
    rc = from_json("{\"server_addr\":\"h:1\",\"log_level\":\"debug\"}", NULL, &cfg, err,
                   sizeof(err));
    if (rc == 0) k_cfg_source.release(cfg);
    LOG_WRN("probe");
    LOG_INF("probe");
    mqvpn_log_set_level(MQVPN_LOG_INFO);
    mqvpn_log_swap_sink(old_fn, old_ctx, NULL, NULL);
    if (r.n_wrn != 1 || r.n_inf != 0) fail("from_json_does_not_touch_log_level", "level");
}

static void
test_from_json_keeps_process_keys(void)
{
    mqvpn_client_cfg_t st = default_startup();
    st.client_mgmt_enabled = 1;
    st.client_mgmt_persistent = 1;
    st.log_level = MQVPN_LOG_DEBUG;
    st.client_mgmt_endpoint = "/run/x.sock";
    mqvpn_client_cfg_t *cfg;
    char err[256];
    if (from_json("{\"server_addr\":\"h:1\",\"client_mgmt_enabled\":false,"
                  "\"client_mgmt_endpoint\":\"/tmp/other\",\"log_level\":\"error\"}",
                  &st, &cfg, err, sizeof(err)) != 0) {
        fail("from_json_keeps_process_keys", err);
        return;
    }
    if (cfg->client_mgmt_enabled != 1 || cfg->client_mgmt_persistent != 1 ||
        cfg->log_level != MQVPN_LOG_DEBUG ||
        strcmp(cfg->client_mgmt_endpoint, "/run/x.sock") != 0)
        fail("from_json_keeps_process_keys", "values");
    k_cfg_source.release(cfg);

    /* keys of the wrong type are ignored too, not refused */
    if (from_json("{\"server_addr\":\"h:1\",\"client_mgmt_enabled\":0,\"log_level\":7}",
                  &st, &cfg, err, sizeof(err)) != 0) {
        fail("from_json_ignored_key_bad_type", err);
        return;
    }
    if (cfg->client_mgmt_enabled != 1 || cfg->log_level != MQVPN_LOG_DEBUG)
        fail("from_json_ignored_key_bad_type", "values");
    k_cfg_source.release(cfg);
}

static void
test_from_json_storage_is_owned(void)
{
    char *buf = strdup("{\"server_addr\":\"own.example:443\",\"auth_key\":\"owned-key\","
                       "\"paths\":[\"eth9\"],\"dns\":[\"192.0.2.53\"]}");
    size_t len = strlen(buf);
    mqvpn_client_cfg_t *cfg;
    char err[256];
    int rc = from_json(buf, NULL, &cfg, err, sizeof(err));
    memset(buf, 'X', len);
    free(buf);
    if (rc != 0) {
        fail("from_json_storage_is_owned", err);
        return;
    }
    if (strcmp(cfg->server_addr, "own.example") != 0 ||
        strcmp(cfg->auth_key, "owned-key") != 0 || cfg->n_paths != 1 ||
        strcmp(cfg->path_ifaces[0], "eth9") != 0 || cfg->n_dns != 1 ||
        strcmp(cfg->dns_servers[0], "192.0.2.53") != 0)
        fail("from_json_storage_is_owned", "values");
    k_cfg_source.release(cfg);
}

/* 40 Japanese characters, 120 bytes: "イーサネット" six times, then "イーサネ" */
#define JA6  "\xe3\x82\xa4\xe3\x83\xbc\xe3\x82\xb5\xe3\x83\x8d\xe3\x83\x83\xe3\x83\x88"
#define JA40 JA6 JA6 JA6 JA6 JA6 JA6 "\xe3\x82\xa4\xe3\x83\xbc\xe3\x82\xb5\xe3\x83\x8d"

/* A path named with 40 Japanese characters is accepted, and the name and a
 * TUN name of the same length reach the session cfg whole. */
static void
test_from_json_long_utf8_names(void)
{
    mqvpn_client_cfg_t *cfg;
    char err[256];
    if (from_json("{\"server_addr\":\"h:1\",\"tun_name\":\"" JA40 "\",\"paths\":[\"" JA40
                  "\"]}",
                  NULL, &cfg, err, sizeof(err)) != 0) {
        fail("from_json_long_utf8_names", err);
        return;
    }
    if (cfg->n_paths != 1 || strcmp(cfg->path_ifaces[0], JA40) != 0 ||
        strcmp(cfg->tun_name, JA40) != 0)
        fail("from_json_long_utf8_names", "a name was cut");
    k_cfg_source.release(cfg);
}

static void
noop_sink(mqvpn_log_level_t level, const char *msg, void *ctx)
{
    (void)level, (void)msg, (void)ctx;
}

static void
test_from_json_restores_log_sink(void)
{
    int tag;
    mqvpn_log_fn old_fn, fn;
    void *old_ctx, *ctx;
    mqvpn_log_swap_sink(noop_sink, &tag, &old_fn, &old_ctx);
    mqvpn_client_cfg_t *cfg;
    char err[256];
    if (from_json("{\"server_addr\":\"h:1\"}", NULL, &cfg, err, sizeof(err)) == 0)
        k_cfg_source.release(cfg);
    else
        fail("from_json_restores_log_sink", err);
    mqvpn_log_swap_sink(noop_sink, &tag, &fn, &ctx);
    if (fn != noop_sink || ctx != &tag) fail("from_json_restores_log_sink", "after ok");
    if (from_json("{", NULL, &cfg, err, sizeof(err)) == 0) {
        fail("from_json_restores_log_sink", "accepted");
        k_cfg_source.release(cfg);
    }
    /* another thread may call the capture sink late or with a stale ctx */
    capture_first_error(MQVPN_LOG_ERROR, "late line", NULL);
    capture_first_error(MQVPN_LOG_WARN, "late line", &tag);
    mqvpn_log_swap_sink(old_fn, old_ctx, &fn, &ctx);
    if (fn != noop_sink || ctx != &tag) fail("from_json_restores_log_sink", "after fail");
}

int
main(void)
{
    mqvpn_file_config_t f;
    base_config(&f);
    char *base_client = run_mode(&f, "client");
    char *base_server = run_mode(&f, "server");

    size_t n_keys = sizeof(cfg_keys) / sizeof(cfg_keys[0]);
    for (size_t i = 0; i < n_keys; i++) {
        const cfg_key_desc_t *d = &cfg_keys[i];
        const char *key = d->json_key ? d->json_key : d->ini_key;
        const char *ini = d->ini_key ? d->ini_key : "-";
        base_config(&f);
        set_other_value(&f, d, key);
        char *client = run_mode(&f, "client");
        char *server = run_mode(&f, "server");
        int c_only =
            listed(client_only, sizeof(client_only) / sizeof(client_only[0]), key);
        int s_only =
            listed(server_only, sizeof(server_only) / sizeof(server_only[0]), key);
        if (!s_only && strcmp(client, base_client) == 0) {
            fprintf(stderr,
                    "FAIL [%s] %s (%s): does not reach the client cfg; copy it in "
                    "build_client_cfg() or list it in server_only\n",
                    section_name(d->section), ini, key);
            g_fail++;
        }
        if (!c_only && strcmp(server, base_server) == 0) {
            fprintf(stderr,
                    "FAIL [%s] %s (%s): does not reach the server cfg; copy it in "
                    "build_server_cfg() or list it in client_only\n",
                    section_name(d->section), ini, key);
            g_fail++;
        }
        free(client);
        free(server);
    }
    free(base_client);
    free(base_server);
    test_persistent_requires_enabled();
    test_persistent_without_server();
    test_from_json_minimal();
    test_from_json_non_default_names();
    test_from_json_failures();
    test_session_paths_required();
    test_from_json_mode_client_ok();
    test_from_json_unknown_key_ignored();
    test_from_json_does_not_touch_log_level();
    test_from_json_keeps_process_keys();
    test_from_json_storage_is_owned();
    test_from_json_long_utf8_names();
    test_from_json_restores_log_sink();
    printf("test_cli_cfg: %zu keys, %d failed\n", n_keys, g_fail);
    return g_fail == 0 ? 0 : 1;
}
