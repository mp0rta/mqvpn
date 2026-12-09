// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * config.c — INI/JSON configuration file parser for mqvpn
 *
 * Scalar keys are described ONCE in cfg_keys[]; both the INI and JSON
 * parsers walk that table. To add a scalar key: add one table row (and a
 * test in tests/test_config.c). Complex keys (DNS/User/Path/ReorderRule)
 * are hand-written in both parsers.
 */
#include "config.h"
#include "mqvpn_config_rules.h"
#include "mqvpn_sched_names.h"
#include "json_util.h"
#include "user_spec.h"
#include "libmqvpn.h"
#include "log.h"
#include "mqvpn_pin.h"
#include "redundant_tx.h"

#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#ifdef _MSC_VER
#  define strcasecmp _stricmp
#endif

/* ---- helpers ---- */

/* Trim leading and trailing whitespace in-place, return pointer to start */
static char *
trim(char *s)
{
    while (isspace((unsigned char)*s))
        s++;
    if (*s == '\0') return s;
    char *end = s + strlen(s) - 1;
    while (end > s && isspace((unsigned char)*end))
        *end-- = '\0';
    return s;
}

/* Parse boolean: "true" → 1, "false" → 0 (any case), anything else → -1 */
static int
parse_bool(const char *val)
{
    if (strcasecmp(val, "true") == 0) return 1;
    if (strcasecmp(val, "false") == 0) return 0;
    return -1;
}

static int
parse_int_strict(const char *val, int *out)
{
    if (!val || !out || *val == '\0') return -1;

    errno = 0;
    char *end = NULL;
    long v = strtol(val, &end, 10);
    if (end == val || *end != '\0' || errno == ERANGE || v < INT_MIN || v > INT_MAX) {
        return -1;
    }

    *out = (int)v;
    return 0;
}

static int
parse_u64_strict(const char *val, unsigned long long *out)
{
    if (!val || !out || *val < '0' || *val > '9') return -1;

    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(val, &end, 10);
    if (end == val || *end != '\0' || errno == ERANGE) {
        return -1;
    }

    *out = v;
    return 0;
}

/* Section IDs */
enum {
    SEC_NONE = 0,
    SEC_INTERFACE,
    SEC_SERVER,
    SEC_TLS,
    SEC_AUTH,
    SEC_MULTIPATH,
    SEC_CONTROL,
    SEC_CLIENT_MGMT,
    SEC_REORDER,
    SEC_REORDER_RULE,
    SEC_HYBRID,
    SEC_ADVANCED,
};

static int
parse_section(const char *name)
{
    if (strcasecmp(name, "Interface") == 0) return SEC_INTERFACE;
    if (strcasecmp(name, "Server") == 0) return SEC_SERVER;
    if (strcasecmp(name, "TLS") == 0) return SEC_TLS;
    if (strcasecmp(name, "Auth") == 0) return SEC_AUTH;
    if (strcasecmp(name, "Multipath") == 0) return SEC_MULTIPATH;
    if (strcasecmp(name, "Control") == 0) return SEC_CONTROL;
    if (strcasecmp(name, "ClientManagement") == 0) return SEC_CLIENT_MGMT;
    if (strcasecmp(name, "Reorder") == 0) return SEC_REORDER;
    if (strcasecmp(name, "ReorderRule") == 0) return SEC_REORDER_RULE;
    if (strcasecmp(name, "Hybrid") == 0) return SEC_HYBRID;
    if (strcasecmp(name, "Advanced") == 0) return SEC_ADVANCED;
    return -1;
}

static const char *
section_name(int section)
{
    switch (section) {
    case SEC_INTERFACE: return "Interface";
    case SEC_SERVER: return "Server";
    case SEC_TLS: return "TLS";
    case SEC_AUTH: return "Auth";
    case SEC_MULTIPATH: return "Multipath";
    case SEC_CONTROL: return "Control";
    case SEC_CLIENT_MGMT: return "ClientManagement";
    case SEC_REORDER: return "Reorder";
    case SEC_REORDER_RULE: return "ReorderRule";
    case SEC_HYBRID: return "Hybrid";
    case SEC_ADVANCED: return "Advanced";
    default: return "?";
    }
}

/* RedundantPorts: a bad list sets redundant_ports_err (the CLI then refuses to
 * start) instead of degrading to "all UDP". `val` is already trimmed. */
/* Bounded copy with an explicit NUL: a too-long value is kept truncated. */
static void
store_redundant_ports(mqvpn_file_config_t *cfg, const char *val)
{
    size_t n = strlen(val);
    if (n > sizeof(cfg->redundant_ports) - 1) n = sizeof(cfg->redundant_ports) - 1;
    memcpy(cfg->redundant_ports, val, n);
    cfg->redundant_ports[n] = '\0';
}

static void
set_redundant_ports(mqvpn_file_config_t *cfg, const char *val)
{
    uint16_t tmp[MQVPN_REDUNDANT_MAX_PORTS];
    /* The value is stored even when bad (for the error message); consumers
     * must check redundant_ports_err before using it. */
    store_redundant_ports(cfg, val);
    cfg->redundant_ports_err =
        strlen(val) >= sizeof(cfg->redundant_ports) - 1 ||
        mqvpn_redundant_parse_ports(val, tmp, MQVPN_REDUNDANT_MAX_PORTS) < 0;
}

/* Split comma-separated DNS list into cfg->dns_servers[] */
static void
parse_dns_list(mqvpn_file_config_t *cfg, const char *val)
{
    cfg->n_dns = 0;
    const char *p = val;
    while (*p && cfg->n_dns < MQVPN_CONFIG_MAX_DNS) {
        /* skip leading whitespace and commas */
        while (*p == ',' || isspace((unsigned char)*p))
            p++;
        if (*p == '\0') break;

        const char *start = p;
        while (*p && *p != ',')
            p++;

        /* copy and trim trailing whitespace */
        size_t len = (size_t)(p - start);
        if (len >= sizeof(cfg->dns_servers[0])) len = sizeof(cfg->dns_servers[0]) - 1;
        memcpy(cfg->dns_servers[cfg->n_dns], start, len);
        cfg->dns_servers[cfg->n_dns][len] = '\0';

        /* trim trailing whitespace from the copied entry */
        char *end = cfg->dns_servers[cfg->n_dns] + len - 1;
        while (end >= cfg->dns_servers[cfg->n_dns] && isspace((unsigned char)*end))
            *end-- = '\0';

        if (cfg->dns_servers[cfg->n_dns][0] != '\0') cfg->n_dns++;
    }
}

static void
add_user_entry(mqvpn_file_config_t *cfg, const char *name, const char *key,
               const char *ip, int lineno, const char *path)
{
    if (!name || !key || name[0] == '\0' || key[0] == '\0') {
        LOG_WRN("%s:%d: invalid user entry", path, lineno);
        return;
    }
    if (strlen(name) >= sizeof(cfg->user_names[0])) {
        LOG_WRN("%s:%d: username exceeds %zu bytes; ignoring", path, lineno,
                sizeof(cfg->user_names[0]) - 1);
        return;
    }

    /* Reject characters that would break JSON serialization in control API */
    for (const char *p = name; *p; p++) {
        if (*p == '"' || *p == '\\' || (unsigned char)*p < 0x20) {
            LOG_WRN("%s:%d: username contains invalid character", path, lineno);
            return;
        }
    }

    for (int i = 0; i < cfg->n_users; i++) {
        if (strcmp(cfg->user_names[i], name) == 0) {
            snprintf(cfg->user_keys[i], sizeof(cfg->user_keys[i]), "%s", key);
            if (ip) snprintf(cfg->user_ips[i], sizeof(cfg->user_ips[i]), "%s", ip);
            return;
        }
    }

    if (cfg->n_users >= MQVPN_CONFIG_MAX_USERS) {
        LOG_WRN("%s:%d: max %d users supported, ignoring '%s'", path, lineno,
                MQVPN_CONFIG_MAX_USERS, name);
        return;
    }

    snprintf(cfg->user_names[cfg->n_users], sizeof(cfg->user_names[cfg->n_users]), "%s",
             name);
    snprintf(cfg->user_keys[cfg->n_users], sizeof(cfg->user_keys[cfg->n_users]), "%s",
             key);
    snprintf(cfg->user_ips[cfg->n_users], sizeof(cfg->user_ips[cfg->n_users]), "%s",
             ip ? ip : "");
    cfg->n_users++;
}

/* Returns -1 when the fixed address is not IPv4 (a load error), 0 otherwise; other
 * malformed entries are warned about and skipped. */
static int
parse_user_pair(mqvpn_file_config_t *cfg, const char *val, int lineno, const char *path)
{
    char pair[360];
    snprintf(pair, sizeof(pair), "%s", val);
    char *name, *key, *ip;
    int rc = mqvpn_user_spec_split(pair, &name, &key, &ip);
    if (rc == -2) {
        LOG_ERR("%s:%d: [Auth] User: the fixed address is not an IPv4 address (in "
                "NAME:KEY:IP a key cannot contain ':'; use the JSON \"users\" object "
                "form for such a key)",
                path, lineno);
        return -1;
    }
    if (rc < 0) {
        LOG_WRN("%s:%d: [Auth] User must be NAME:KEY", path, lineno);
        return 0;
    }

    add_user_entry(cfg, name, key, ip, lineno, path);
    return 0;
}

/* Parse JSON string array into max_items rows of item_size bytes at out,
 * silently capping at max_items (parity with INI Path=/DNS= lists). Extra
 * entries are type-checked but not copied. */
static int
json_read_string_array(yyjson_val *arr, char *out, size_t item_size, int max_items,
                       int *n_items)
{
    if (!yyjson_is_arr(arr) || !out || !n_items) return -1;

    int n = 0;
    int dropped = 0;
    yyjson_arr_iter it = yyjson_arr_iter_with(arr);
    yyjson_val *el;
    while ((el = yyjson_arr_iter_next(&it)) != NULL) {
        if (n < max_items) {
            if (json_copy_str(el, out + (size_t)n * item_size, item_size) < 0) return -1;
            n++;
        } else {
            char spill[1]; /* an extra entry is only type-checked */
            if (json_copy_str(el, spill, sizeof(spill)) < 0) return -1;
            dropped++;
        }
    }

    if (dropped)
        LOG_WRN("JSON: array capped at %d items, dropped %d", max_items, dropped);
    *n_items = n;
    return 0;
}

static int
json_add_user_cb(void *ctx, const char *name, const char *key, const char *ip)
{
    struct in_addr a;
    if (ip && inet_pton(AF_INET, ip, &a) != 1) return -1;
    /* add_user_entry() logs and skips invalid/duplicate/overflow entries
     * rather than failing the whole parse; preserve that here. */
    add_user_entry((mqvpn_file_config_t *)ctx, name, key, ip, 0, "json");
    return 0;
}

static int
json_read_users(mqvpn_file_config_t *cfg, yyjson_val *v)
{
    if (!cfg || !yyjson_is_arr(v)) return -1;
    cfg->n_users = 0;
    return mqvpn_json_parse_users(v, cfg, json_add_user_cb);
}

/* Parse the "reorder_rules" JSON array of {proto, port, profile} objects into
 * cfg->reorder.rules[], mirroring json_read_users(). Reuses the same value
 * mappers (parse_reorder_proto/parse_reorder_profile) and the same per-rule
 * begin/cap/no-clobber discipline as the INI [ReorderRule] path: each accepted
 * object is seeded with begin-time defaults (proto UDP, profile QUIC_BULK) and
 * over-cap objects are dropped without touching the last accepted rule. An
 * invalid proto/profile/port warns but keeps the begin-time default (the rule
 * is still added), exactly as the INI parser does. Returns 0 on success, -1 if
 * the value is not an array or an element is not an object. Declared here;
 * defined after the reorder mappers below. */
static int json_read_reorder_rules(mqvpn_file_config_t *cfg, yyjson_val *arr);

/* [Hybrid] Tcp mapping: stream|raw|auto (case-insensitive). Returns 0 on a
 * recognized value (and writes *out), -1 otherwise — invalid values keep the
 * default (AUTO from mqvpn_hybrid_config_default). */
static int
parse_hybrid_tcp_mode(const char *val, mqvpn_hybrid_tcp_mode_t *out)
{
    if (strcasecmp(val, "stream") == 0) {
        *out = MQVPN_HYBRID_TCP_STREAM;
        return 0;
    }
    if (strcasecmp(val, "raw") == 0) {
        *out = MQVPN_HYBRID_TCP_RAW;
        return 0;
    }
    if (strcasecmp(val, "auto") == 0) {
        *out = MQVPN_HYBRID_TCP_AUTO;
        return 0;
    }
    return -1;
}

/* Parse an L4 protocol token for [ReorderRule] Proto. v1 only handles UDP
 * (the only eligible protocol, §4); a bare numeric value is also accepted. */
static int
parse_reorder_proto(const char *val, uint8_t *out)
{
    if (strcasecmp(val, "udp") == 0) {
        *out = MQVPN_IPPROTO_UDP;
        return 0;
    }
    int v = 0;
    if (parse_int_strict(val, &v) == 0 && v >= 0 && v <= 255) {
        *out = (uint8_t)v;
        return 0;
    }
    return -1;
}

static int
parse_reorder_profile(const char *val, mqvpn_reorder_profile_t *out)
{
    if (strcasecmp(val, "quic_bulk") == 0) {
        *out = MQVPN_RPROF_QUIC_BULK;
        return 0;
    }
    if (strcasecmp(val, "low_latency") == 0) {
        *out = MQVPN_RPROF_LOW_LATENCY;
        return 0;
    }
    if (strcasecmp(val, "default_udp") == 0) {
        *out = MQVPN_RPROF_DEFAULT_UDP;
        return 0;
    }
    if (strcasecmp(val, "cellular_bond") == 0) {
        *out = MQVPN_RPROF_CELLULAR_BOND;
        return 0;
    }
    if (strcasecmp(val, "fiber_lte") == 0) {
        *out = MQVPN_RPROF_FIBER_LTE;
        return 0;
    }
    return -1;
}

/* u32 helper sharing parse_u64_strict's strictness, with a range clamp. */
static int
parse_u32_strict(const char *val, uint32_t *out)
{
    unsigned long long v = 0;
    if (parse_u64_strict(val, &v) < 0 || v > 0xffffffffULL) return -1;
    *out = (uint32_t)v;
    return 0;
}

/* Begin a new [ReorderRule] instance: push a default-initialized rule slot that
 * subsequent Proto/Port/Profile keys fill in (mirrors [Multipath] Path= cap
 * handling). Returns 0 on success, -1 if the rule cap is hit (already warned). */
static int
reorder_rule_begin(mqvpn_file_config_t *cfg, int lineno, const char *path)
{
    if (cfg->reorder.n_rules >= MQVPN_REORDER_MAX_RULES) {
        LOG_WRN("%s:%d: max %d reorder rules supported, ignoring [ReorderRule]", path,
                lineno, MQVPN_REORDER_MAX_RULES);
        return -1;
    }
    mqvpn_reorder_rule_t *r = &cfg->reorder.rules[cfg->reorder.n_rules];
    /* Zero every field first (per-rule params = unset; finalize's precedence
     * depends on explicit_*==0). One memset covers all fields and doesn't rely
     * on a prior whole-struct memset surviving into a reused config. */
    memset(r, 0, sizeof(*r));
    r->proto = MQVPN_IPPROTO_UDP;       /* v1 default: UDP */
    r->profile = MQVPN_RPROF_QUIC_BULK; /* port stays 0 = match-any until Port= */
    cfg->reorder.n_rules++;
    return 0;
}

/* ── Scalar config key descriptor table ──────────────────────────────────
 * ONE row per scalar key, walked by BOTH the INI parser (cfg_key_apply_ini,
 * called from handle_kv) and the JSON parser (cfg_key_apply_json, called
 * from mqvpn_config_load_json_filecfg). Complex keys (DNS, User, Path,
 * ReorderRule, JSON "mode") stay hand-written in their parsers.
 * Adding a scalar key = adding one row here.
 */

typedef enum {
    CFGK_STR,             /* char[]: snprintf copy, silent truncation          */
    CFGK_STR_FIT,         /* char[]: a value that does not fit is invalid      */
    CFGK_FILE_MODE,       /* int: octal string up to 07777                     */
    CFGK_BOOL,            /* int: INI true/false, JSON bool; bad = load error  */
    CFGK_INT,             /* int: int_ok() gate; optional fallback on invalid  */
    CFGK_U32,             /* uint32_t: inclusive max bound                     */
    CFGK_U16,             /* uint16_t: max 0xffff                              */
    CFGK_U64,             /* 64-bit unsigned: inclusive max bound              */
    CFGK_HYBRID_TCP_MODE, /* mqvpn_hybrid_tcp_mode_t via parse_hybrid_tcp_mode */
    CFGK_PIN,             /* char[]: server pin; a bad value fails the load    */
} cfg_key_type_t;

typedef struct {
    uint8_t section;      /* SEC_*: INI section; SEC_REORDER / SEC_HYBRID
                             double as "inside the JSON reorder / hybrid
                             object" scope                                  */
    const char *ini_key;  /* NULL = JSON-only key                           */
    const char *json_key; /* NULL = INI-only key                           */
    cfg_key_type_t type;
    size_t offset;            /* offsetof(mqvpn_file_config_t, field)    */
    size_t size;              /* CFGK_STR / CFGK_STR_FIT: sizeof(field)  */
    unsigned long long max;   /* CFGK_U32/U16/U64: inclusive upper bound */
    int (*int_ok)(long v);    /* CFGK_INT: NULL = accept any parsed      */
    int has_invalid_fallback; /* CFGK_INT: write fallback when invalid   */
    int invalid_fallback;
    void (*post_set)(mqvpn_file_config_t *cfg); /* side effect, NULL = none */
} cfg_key_desc_t;

_Static_assert(sizeof(unsigned long long) == sizeof(uint64_t),
               "CFGK_U64 stores through a single 8-byte write");
_Static_assert(
    sizeof(((mqvpn_file_config_t *)0)->tun_name) <= MQVPN_CONFIG_IFNAME_MAX &&
        sizeof(((mqvpn_file_config_t *)0)->listen) <= MQVPN_CONFIG_IFNAME_MAX &&
        sizeof(((mqvpn_file_config_t *)0)->server_addr) <= MQVPN_CONFIG_IFNAME_MAX &&
        sizeof(((mqvpn_file_config_t *)0)->control_listen) <= MQVPN_CONFIG_IFNAME_MAX &&
        sizeof(((mqvpn_file_config_t *)0)->client_mgmt_endpoint) <=
            MQVPN_CONFIG_IFNAME_MAX,
    "cfg_key_apply_json sbuf must cover the largest CFGK_STR field");
_Static_assert(sizeof(mqvpn_reorder_mode_t) == sizeof(int) && MQVPN_REORDER_OFF == 0 &&
                   MQVPN_REORDER_ON == 1,
               "[Reorder] Enabled is a CFGK_BOOL row stored through an int");

/* post_set hooks */
static void
cfgk_post_mark_server(mqvpn_file_config_t *cfg)
{
    cfg->is_server = 1;
}

static void
cfgk_post_mirror_auth_key(mqvpn_file_config_t *cfg)
{
    /* INI [Auth] Key is mode-agnostic: mirror into server_auth_key. */
    snprintf(cfg->server_auth_key, sizeof(cfg->server_auth_key), "%s", cfg->auth_key);
}

static void
cfgk_post_warn_server_auth_key(mqvpn_file_config_t *cfg)
{
    /* JSON-only row (ini_key NULL), so this fires only for JSON configs.
     * The key was never documented and 'auth_key' serves both roles via the
     * effective-key fallback in main.c; accepted for compatibility until
     * removal in a future release. */
    (void)cfg;
    LOG_WRN("JSON: 'server_auth_key' is deprecated; use 'auth_key'");
}

static void
cfgk_post_explicit_wait(mqvpn_file_config_t *cfg)
{
    cfg->reorder.has_explicit_wait = 1;
}

static void
cfgk_post_explicit_cap(mqvpn_file_config_t *cfg)
{
    cfg->reorder.has_explicit_cap = 1;
}

#define CFGK_OFF(field) offsetof(mqvpn_file_config_t, field)

/* Row helpers keep the table readable; positional init otherwise. */
#define CFG_STR(sec, ik, jk, field)                                        \
    {                                                                      \
        (sec), (ik), (jk), CFGK_STR, CFGK_OFF(field),                      \
            sizeof(((mqvpn_file_config_t *)0)->field), 0, NULL, 0, 0, NULL \
    }
/* For values where a truncated string would mean something else (a group
 * name): too long = invalid, field left at its default. */
#define CFG_STR_FIT(sec, ik, jk, field)                                    \
    {                                                                      \
        (sec), (ik), (jk), CFGK_STR_FIT, CFGK_OFF(field),                  \
            sizeof(((mqvpn_file_config_t *)0)->field), 0, NULL, 0, 0, NULL \
    }
#define CFG_STR_POST(sec, ik, jk, field, post)                               \
    {                                                                        \
        (sec), (ik), (jk), CFGK_STR, CFGK_OFF(field),                        \
            sizeof(((mqvpn_file_config_t *)0)->field), 0, NULL, 0, 0, (post) \
    }
#define CFG_PIN(sec, ik, jk, field)                                        \
    {                                                                      \
        (sec), (ik), (jk), CFGK_PIN, CFGK_OFF(field),                      \
            sizeof(((mqvpn_file_config_t *)0)->field), 0, NULL, 0, 0, NULL \
    }
#define CFG_BOOL(sec, ik, jk, field)                                          \
    {                                                                         \
        (sec), (ik), (jk), CFGK_BOOL, CFGK_OFF(field), 0, 0, NULL, 0, 0, NULL \
    }
#define CFG_INT(sec, ik, jk, field, okfn)                                      \
    {                                                                          \
        (sec), (ik), (jk), CFGK_INT, CFGK_OFF(field), 0, 0, (okfn), 0, 0, NULL \
    }
#define CFG_INT_FB(sec, ik, jk, field, okfn, fb)                                  \
    {                                                                             \
        (sec), (ik), (jk), CFGK_INT, CFGK_OFF(field), 0, 0, (okfn), 1, (fb), NULL \
    }
#define CFG_U32(sec, ik, jk, field)                                                      \
    {                                                                                    \
        (sec), (ik), (jk), CFGK_U32, CFGK_OFF(field), 0, 0xffffffffULL, NULL, 0, 0, NULL \
    }
#define CFG_U32_POST(sec, ik, jk, field, post)                                      \
    {                                                                               \
        (sec), (ik), (jk), CFGK_U32, CFGK_OFF(field), 0, 0xffffffffULL, NULL, 0, 0, \
            (post)                                                                  \
    }
#define CFG_U16(sec, ik, jk, field)                                                  \
    {                                                                                \
        (sec), (ik), (jk), CFGK_U16, CFGK_OFF(field), 0, 0xffffULL, NULL, 0, 0, NULL \
    }
#define CFG_U64(sec, ik, jk, field, maxv)                                         \
    {                                                                             \
        (sec), (ik), (jk), CFGK_U64, CFGK_OFF(field), 0, (maxv), NULL, 0, 0, NULL \
    }

static const cfg_key_desc_t cfg_keys[] = {
    /* [Interface] */
    CFG_STR(SEC_INTERFACE, "TunName", "tun_name", tun_name),
    CFG_STR_POST(SEC_INTERFACE, "Listen", "listen", listen, cfgk_post_mark_server),
    CFG_STR(SEC_INTERFACE, "Subnet", "subnet", subnet),
    CFG_STR(SEC_INTERFACE, "Subnet6", "subnet6", subnet6),
    CFG_STR(SEC_INTERFACE, "LogLevel", "log_level", log_level),
    CFG_BOOL(SEC_INTERFACE, "KillSwitch", "kill_switch", kill_switch),
    CFG_BOOL(SEC_INTERFACE, "ManageRoutes", "manage_routes", manage_routes),
    CFG_BOOL(SEC_INTERFACE, "Reconnect", "reconnect", reconnect),
    /* int_ok gates are the library's range predicates (mqvpn_config_rules.h) */
    CFG_INT(SEC_INTERFACE, "ReconnectInterval", "reconnect_interval", reconnect_interval,
            mqvpn_reconnect_interval_ok),
    CFG_INT(SEC_INTERFACE, "MTU", "mtu", tun_mtu, mqvpn_mtu_ok),
    CFG_INT(SEC_INTERFACE, "PathMTU", "path_mtu", path_mtu, mqvpn_mtu_ok),
    CFG_BOOL(SEC_INTERFACE, "PMTUD", "pmtud", pmtud),
    /* [Server] */
    CFG_STR(SEC_SERVER, "Address", "server_addr", server_addr),
    CFG_STR(SEC_SERVER, "ServerName", "tls_server_name", tls_server_name),
    CFG_BOOL(SEC_SERVER, "Insecure", "insecure", insecure),
    CFG_PIN(SEC_SERVER, "Pin", "pin", server_pin),
    /* [TLS] */
    CFG_STR(SEC_TLS, "Cert", "cert_file", cert_file),
    CFG_STR(SEC_TLS, "Key", "key_file", key_file),
    /* [Auth] — INI Key is mode-agnostic dual-write; JSON has two keys */
    CFG_STR_POST(SEC_AUTH, "Key", NULL, auth_key, cfgk_post_mirror_auth_key),
    CFG_STR(SEC_AUTH, NULL, "auth_key", auth_key),
    CFG_STR_POST(SEC_AUTH, NULL, "server_auth_key", server_auth_key,
                 cfgk_post_warn_server_auth_key),
    CFG_INT_FB(SEC_AUTH, "MaxClients", "max_clients", max_clients, mqvpn_max_clients_ok,
               MQVPN_MAX_CLIENTS_DEFAULT),
    /* [Control] */
    CFG_STR(SEC_CONTROL, "Listen", "control_listen", control_listen),
    /* [ClientManagement] — client-side management IPC (off by default) */
    CFG_BOOL(SEC_CLIENT_MGMT, "Enabled", "client_mgmt_enabled", client_mgmt_enabled),
    CFG_BOOL(SEC_CLIENT_MGMT, "Persistent", "client_mgmt_persistent",
             client_mgmt_persistent),
    CFG_STR(SEC_CLIENT_MGMT, "Endpoint", "client_mgmt_endpoint", client_mgmt_endpoint),
    {SEC_CLIENT_MGMT, "SocketMode", "client_mgmt_socket_mode", CFGK_FILE_MODE,
     CFGK_OFF(client_mgmt_socket_mode), 0, 0, NULL, 0, 0, NULL},
    CFG_STR_FIT(SEC_CLIENT_MGMT, "SocketGroup", "client_mgmt_socket_group",
                client_mgmt_socket_group),
    /* [Multipath] */
    CFG_STR(SEC_MULTIPATH, "Scheduler", "scheduler", scheduler),
    CFG_BOOL(SEC_MULTIPATH, "AllowClientScheduler", "allow_client_scheduler",
             allow_client_scheduler),
    CFG_BOOL(SEC_MULTIPATH, "RequestServerScheduler", "request_server_scheduler",
             request_server_scheduler),
    CFG_STR(SEC_MULTIPATH, "Reinjection", "reinjection", reinjection),
    CFG_INT_FB(SEC_MULTIPATH, "ReinjectionSrttFactorPct", "reinjection_srtt_factor_pct",
               reinjection_srtt_factor_pct, mqvpn_reinj_srtt_factor_pct_ok,
               MQVPN_REINJ_SRTT_FACTOR_PCT_DEFAULT),
    CFG_INT_FB(SEC_MULTIPATH, "ReinjectionHardDeadlineMs", "reinjection_hard_deadline_ms",
               reinjection_hard_deadline_ms, mqvpn_reinj_deadline_ms_ok,
               MQVPN_REINJ_HARD_DEADLINE_MS_DEFAULT),
    CFG_INT_FB(SEC_MULTIPATH, "ReinjectionDeadlineLowerBoundMs",
               "reinjection_deadline_lower_bound_ms", reinjection_deadline_lower_bound_ms,
               mqvpn_reinj_deadline_ms_ok, MQVPN_REINJ_DEADLINE_LOWER_BOUND_MS_DEFAULT),
    CFG_BOOL(SEC_MULTIPATH, "Redundant", "redundant", redundant),
    CFG_BOOL(SEC_MULTIPATH, "RedundantDedup", "redundant_dedup", redundant_dedup),
    CFG_STR(SEC_MULTIPATH, "CC", "cc", cc),
    CFG_U64(SEC_MULTIPATH, "InitMaxPathId", "init_max_path_id", init_max_path_id,
            MQVPN_INIT_MAX_PATH_ID_MAX),
    /* xquic BBRv2 extensions, default true (mqvpn_config_defaults). */
    CFG_BOOL(SEC_MULTIPATH, "Bbr2FastConvergence", "bbr2_fast_convergence",
             bbr2_fast_convergence),
    CFG_BOOL(SEC_MULTIPATH, "Bbr2RttvarCompensation", "bbr2_rttvar_compensation",
             bbr2_rttvar_compensation),
    /* [Reorder] — JSON side lives inside the bounded "reorder" object */
    CFG_BOOL(SEC_REORDER, "Enabled", "enabled", reorder.mode),
    CFG_U32_POST(SEC_REORDER, "MaxWaitMs", "max_wait_ms", reorder.max_wait_ms,
                 cfgk_post_explicit_wait),
    CFG_U32_POST(SEC_REORDER, "CapPackets", "cap_packets", reorder.cap_packets_per_flow,
                 cfgk_post_explicit_cap),
    CFG_U64(SEC_REORDER, "MaxBytesPerFlow", "max_bytes_per_flow",
            reorder.max_buffer_bytes_per_flow, 0xffffffffffffffffULL),
    CFG_U16(SEC_REORDER, "ClassifyWindow", "classify_window", reorder.classify_window),
    CFG_U16(SEC_REORDER, "AckDemoteMaxLarge", "ack_demote_max_large",
            reorder.ack_demote_max_large_packets),
    CFG_U32(SEC_REORDER, "SmallPacketThreshold", "small_packet_threshold",
            reorder.small_packet_threshold_bytes),
    CFG_U32(SEC_REORDER, "ResetMarkPackets", "reset_mark_packets",
            reorder.reset_mark_packets),
    CFG_U32(SEC_REORDER, "ResetIdleGraceMs", "reset_idle_grace_ms",
            reorder.reset_idle_grace_ms),
    CFG_U32(SEC_REORDER, "MaxFlows", "max_flows", reorder.max_flows),
    CFG_U64(SEC_REORDER, "GlobalMaxBytes", "global_max_bytes",
            reorder.global_max_buffer_bytes, 0xffffffffffffffffULL),
    CFG_U32(SEC_REORDER, "IngressIdleSec", "ingress_idle_sec",
            reorder.ingress_idle_timeout_sec),
    CFG_U32(SEC_REORDER, "EgressIdleSec", "egress_idle_sec",
            reorder.egress_idle_timeout_sec),
    /* [Hybrid] — JSON side lives inside the bounded "hybrid" object */
    CFG_BOOL(SEC_HYBRID, "Enabled", "enabled", hybrid.enabled),
    {SEC_HYBRID, "Tcp", "tcp", CFGK_HYBRID_TCP_MODE, CFGK_OFF(hybrid.tcp_mode), 0, 0,
     NULL, 0, 0, NULL},
    CFG_U32(SEC_HYBRID, "TcpMaxFlows", "tcp_max_flows", hybrid.tcp_max_flows),
    CFG_U32(SEC_HYBRID, "TcpIdleTimeoutSec", "tcp_idle_timeout_sec",
            hybrid.tcp_idle_timeout_sec),
    CFG_U32(SEC_HYBRID, "TcpConnectTimeoutSec", "tcp_connect_timeout_sec",
            hybrid.tcp_connect_timeout_sec),
    CFG_U32(SEC_HYBRID, "TcpMaxGlobalFlows", "tcp_max_global_flows",
            hybrid.tcp_max_global_flows),
    /* [Advanced] — JSON side lives inside the bounded "advanced" object.
     * Max mirrors the public setter: above it, xquic's rate x srtt(us)
     * u64 window product overflows (see MQVPN_RECV_RATE_LIMIT_MAX). */
    CFG_U64(SEC_ADVANCED, "RecvRateLimit", "recv_rate_limit", recv_rate_limit,
            MQVPN_RECV_RATE_LIMIT_MAX),
    CFG_BOOL(SEC_ADVANCED, "UdpGso", "udp_gso", udp_gso),
    CFG_BOOL(SEC_ADVANCED, "UdpGro", "udp_gro", udp_gro),
    CFG_BOOL(SEC_ADVANCED, "TunOffload", "tun_offload", tun_offload),
    CFG_BOOL(SEC_ADVANCED, "TunGro", "tun_gro", tun_gro),
};

/* Shared typed store. Returns 0 on success, -1 on invalid value (caller
 * warns per-surface). `v_ull` carries U32/U16/U64 payloads, `v_int` carries
 * BOOL/INT, `v_str` carries STR/REORDER_MODE. */
static int
cfg_key_store(mqvpn_file_config_t *cfg, const cfg_key_desc_t *d, const char *v_str,
              int v_int, unsigned long long v_ull)
{
    char *base = (char *)cfg + d->offset;
    /* memcpy for sub-int/64-bit/enum fields avoids alignment+aliasing questions;
     * int fields store via *(int *) since the offset names a real int member. */
    switch (d->type) {
    case CFGK_STR:
    case CFGK_PIN: snprintf(base, d->size, "%s", v_str); break;
    case CFGK_STR_FIT:
        if (strlen(v_str) >= d->size) return -1;
        snprintf(base, d->size, "%s", v_str);
        break;
    case CFGK_FILE_MODE: {
        char *end;
        unsigned long m = strtoul(v_str, &end, 8);
        if (end == v_str || *end != '\0' || m > 07777) return -1;
        *(int *)base = (int)m;
        break;
    }
    case CFGK_BOOL: *(int *)base = v_int; break;
    case CFGK_INT:
        /* forced-invalid sentinel from the walkers. Note: a genuine input of
         * -2147483648 collides with this sentinel and is rejected too;
         * acceptable since no legal config int is INT_MIN, but a future
         * gate-less signed row author must know. */
        if (v_int == INT_MIN) {
            if (d->has_invalid_fallback) *(int *)base = d->invalid_fallback;
            return -1;
        }
        if (d->int_ok && !d->int_ok(v_int)) {
            if (d->has_invalid_fallback) *(int *)base = d->invalid_fallback;
            return -1;
        }
        *(int *)base = v_int;
        break;
    case CFGK_U32: {
        if (v_ull > d->max) return -1;
        uint32_t u = (uint32_t)v_ull;
        memcpy(base, &u, sizeof(u));
        break;
    }
    case CFGK_U16: {
        if (v_ull > d->max) return -1;
        uint16_t u = (uint16_t)v_ull;
        memcpy(base, &u, sizeof(u));
        break;
    }
    case CFGK_U64: {
        if (v_ull > d->max) return -1;
        memcpy(base, &v_ull, sizeof(v_ull));
        break;
    }
    case CFGK_HYBRID_TCP_MODE: {
        mqvpn_hybrid_tcp_mode_t m = MQVPN_HYBRID_TCP_AUTO;
        if (parse_hybrid_tcp_mode(v_str, &m) < 0) return -1;
        memcpy(base, &m, sizeof(m));
        break;
    }
    }
    if (d->post_set) d->post_set(cfg);
    return 0;
}

/* INI-side walker: returns 1 if (section,key) matched a table row (value
 * applied or warned), 0 if the key is unknown to the table, -1 if the value
 * is an invalid boolean (the load must fail). */
static int
cfg_key_apply_ini(mqvpn_file_config_t *cfg, int section, const char *key, const char *val,
                  int lineno, const char *path)
{
    for (size_t i = 0; i < sizeof(cfg_keys) / sizeof(cfg_keys[0]); i++) {
        const cfg_key_desc_t *d = &cfg_keys[i];
        if (d->section != section || !d->ini_key || strcasecmp(d->ini_key, key) != 0)
            continue;

        int rc = 0;
        switch (d->type) {
        case CFGK_STR:
        case CFGK_STR_FIT:
        case CFGK_FILE_MODE:
        case CFGK_HYBRID_TCP_MODE: rc = cfg_key_store(cfg, d, val, 0, 0); break;
        case CFGK_PIN: {
            /* A malformed pin must never become an unpinned connection:
             * check the raw value (before any truncation) and fail the load.
             * The value is not logged. */
            uint8_t raw[MQVPN_PIN_LEN];
            if (mqvpn_pin_decode(val, raw) < 0) {
                LOG_ERR("%s:%d: invalid [%s] %s; expected 43 base64url characters "
                        "(see 'mqvpn --show-link' on the server)",
                        path, lineno, section_name(section), d->ini_key);
                return -1;
            }
            rc = cfg_key_store(cfg, d, val, 0, 0);
            break;
        }
        case CFGK_BOOL: {
            int bv = parse_bool(val);
            if (bv < 0) {
                LOG_ERR("%s:%d: invalid [%s] %s '%s'; use true or false", path, lineno,
                        section_name(section), d->ini_key, val);
                return -1;
            }
            rc = cfg_key_store(cfg, d, NULL, bv, 0);
            break;
        }
        case CFGK_INT: {
            /* INT_MIN sentinel: forced-invalid marker so an unparseable value
             * takes the same fallback path as a parsed-but-rejected one
             * (cfg_key_store recognizes the sentinel explicitly). */
            int v = 0;
            if (parse_int_strict(val, &v) < 0)
                rc = d->has_invalid_fallback ? cfg_key_store(cfg, d, NULL, INT_MIN, 0)
                                             : -1;
            else
                rc = cfg_key_store(cfg, d, NULL, v, 0);
            break;
        }
        case CFGK_U32:
        case CFGK_U16: {
            uint32_t v = 0;
            rc = (parse_u32_strict(val, &v) < 0) ? -1 : cfg_key_store(cfg, d, NULL, 0, v);
            break;
        }
        case CFGK_U64: {
            unsigned long long v = 0;
            rc = (parse_u64_strict(val, &v) < 0) ? -1 : cfg_key_store(cfg, d, NULL, 0, v);
            break;
        }
        }
        if (rc < 0)
            LOG_WRN("%s:%d: invalid %s '%s'; %s", path, lineno, d->ini_key, val,
                    d->has_invalid_fallback ? "using default" : "ignoring");
        return 1;
    }
    return 0;
}

/* JSON-side walker: applies every table row that has a json_key. SEC_REORDER
 * rows are looked up in the "reorder" object (ro), SEC_HYBRID rows in the
 * "hybrid" object (hy), SEC_ADVANCED rows in the "advanced" object (adv);
 * everything else in root. A NULL section object skips its rows. Absent keys
 * are silent (forward-compat); present-but-invalid keys warn, except a
 * non-bool value for a bool key, which is an error. Returns -1 if any bool
 * key was invalid (every key is still visited, so all of them are reported),
 * 0 otherwise. */
static int
cfg_key_apply_json(mqvpn_file_config_t *cfg, yyjson_val *root, yyjson_val *ro,
                   yyjson_val *hy, yyjson_val *adv)
{
    /* Must cover the largest CFGK_STR destination (tun_name) or JSON strings
     * would truncate shorter than INI ones. */
    char sbuf[MQVPN_CONFIG_IFNAME_MAX];
    int bad = 0;
    for (size_t i = 0; i < sizeof(cfg_keys) / sizeof(cfg_keys[0]); i++) {
        const cfg_key_desc_t *d = &cfg_keys[i];
        if (!d->json_key) continue;

        yyjson_val *obj = d->section == SEC_REORDER    ? ro
                          : d->section == SEC_HYBRID   ? hy
                          : d->section == SEC_ADVANCED ? adv
                                                       : root;
        const char *scope = d->section == SEC_REORDER    ? "reorder "
                            : d->section == SEC_HYBRID   ? "hybrid "
                            : d->section == SEC_ADVANCED ? "advanced "
                                                         : "";
        yyjson_val *v = yyjson_obj_get(obj, d->json_key);
        if (!v) continue;

        int rc = 0;
        switch (d->type) {
        case CFGK_STR:
        case CFGK_STR_FIT:
        case CFGK_FILE_MODE:
        case CFGK_HYBRID_TCP_MODE:
            if (json_copy_str(v, sbuf, sizeof(sbuf)) < 0)
                rc = -1;
            else
                rc = cfg_key_store(cfg, d, sbuf, 0, 0);
            break;
        case CFGK_PIN: {
            uint8_t raw[MQVPN_PIN_LEN];
            /* the length check also refuses an embedded NUL */
            if (!yyjson_is_str(v) || yyjson_get_len(v) != MQVPN_PIN_STR_LEN ||
                mqvpn_pin_decode(yyjson_get_str(v), raw) < 0) {
                LOG_ERR("JSON: invalid %s%s; expected 43 base64url characters", scope,
                        d->json_key);
                bad = 1;
                continue;
            }
            rc = cfg_key_store(cfg, d, yyjson_get_str(v), 0, 0);
            break;
        }
        case CFGK_BOOL:
            if (!yyjson_is_bool(v)) {
                LOG_ERR("JSON: invalid %s%s; use true or false", scope, d->json_key);
                bad = 1;
                continue;
            }
            rc = cfg_key_store(cfg, d, NULL, yyjson_get_bool(v), 0);
            break;
        case CFGK_INT: {
            int iv = 0;
            if (json_get_int(v, &iv) < 0)
                rc = d->has_invalid_fallback ? cfg_key_store(cfg, d, NULL, INT_MIN, 0)
                                             : -1;
            else
                rc = cfg_key_store(cfg, d, NULL, iv, 0);
            break;
        }
        case CFGK_U32:
        case CFGK_U16:
        case CFGK_U64: {
            /* u64 lexing + table bound == INI parse_u32_strict semantics for
             * u32 fields (accepts (2^31, 2^32); regression pin deb2115). */
            uint64_t uv = 0;
            rc = (json_get_u64(v, &uv) < 0) ? -1 : cfg_key_store(cfg, d, NULL, 0, uv);
            break;
        }
        }
        if (rc < 0)
            LOG_WRN("JSON: invalid %s%s; %s", scope, d->json_key,
                    d->has_invalid_fallback ? "using default" : "ignoring");
    }
    return bad ? -1 : 0;
}

/* Parse a JSON array of "a.b.c.d/n" CIDR strings into out[], capping at
 * max_items (parity with the INI EgressAllow/EgressDeny cap). A malformed
 * CIDR string is skipped with a warning (same tolerance as an invalid INI
 * entry); a non-string element aborts the whole array, same as
 * json_read_string_array. */
static int
json_read_cidr_array(mqvpn_cidr_entry_t *out, int max_items, int *n_items,
                     yyjson_val *arr)
{
    if (!yyjson_is_arr(arr) || !out || !n_items) return -1;

    int n = 0;
    int dropped = 0;
    yyjson_arr_iter it = yyjson_arr_iter_with(arr);
    yyjson_val *el;
    while ((el = yyjson_arr_iter_next(&it)) != NULL) {
        char s[INET6_ADDRSTRLEN + 8];
        if (json_copy_str(el, s, sizeof(s)) < 0) return -1;

        mqvpn_cidr_entry_t entry;
        if (mqvpn_parse_cidr(s, &entry) < 0) {
            LOG_WRN("JSON: invalid hybrid egress CIDR '%s'; ignoring", s);
        } else if (n < max_items) {
            out[n++] = entry;
        } else {
            dropped++;
        }
    }

    if (dropped)
        LOG_WRN("JSON: egress ACL array capped at %d items, dropped %d", max_items,
                dropped);
    *n_items = n;
    return 0;
}

static int
json_read_reorder_rules(mqvpn_file_config_t *cfg, yyjson_val *arr)
{
    if (!cfg || !yyjson_is_arr(arr)) return -1;

    yyjson_arr_iter it = yyjson_arr_iter_with(arr);
    yyjson_val *obj;
    while ((obj = yyjson_arr_iter_next(&it)) != NULL) {
        if (!yyjson_is_obj(obj)) return -1;

        /* Push a default-initialized slot (proto UDP, profile QUIC_BULK, port 0);
         * over-cap rules are dropped without clobbering the last accepted one.
         * lineno 0 / path "json" mirror the synthetic context used by the
         * users array (LOG_WRN only). */
        if (reorder_rule_begin(cfg, 0, "json") == 0) {
            mqvpn_reorder_rule_t *rule = &cfg->reorder.rules[cfg->reorder.n_rules - 1];

            /* proto/profile go to the mapper only when they are strings; any
             * other type keeps the begin-time default without a warning. */
            char s[32];
            if (json_copy_str(yyjson_obj_get(obj, "proto"), s, sizeof(s)) == 0) {
                uint8_t pr = 0;
                if (parse_reorder_proto(s, &pr) == 0)
                    rule->proto = pr;
                else
                    LOG_WRN("JSON: invalid reorder rule proto '%s'; keeping default", s);
            }

            yyjson_val *port_v = yyjson_obj_get(obj, "port");
            if (port_v) {
                int pv = 0;
                if (json_get_int(port_v, &pv) == 0 && pv >= 0 && pv <= 0xffff)
                    rule->port = (uint16_t)pv;
                else
                    LOG_WRN("JSON: invalid reorder rule port; keeping default");
            }

            if (json_copy_str(yyjson_obj_get(obj, "profile"), s, sizeof(s)) == 0) {
                mqvpn_reorder_profile_t prof = MQVPN_RPROF_QUIC_BULK;
                if (parse_reorder_profile(s, &prof) == 0)
                    rule->profile = prof;
                else
                    LOG_WRN("JSON: invalid reorder rule profile '%s'; keeping default",
                            s);
            }

            /* per-rule param overrides, validated exactly like the INI path:
             * max_wait_ms==0 is rejected (use profile default_udp), cap must be
             * a non-zero power of two; rejected values stay unset (explicit_*==0). */
            yyjson_val *wait_v = yyjson_obj_get(obj, "max_wait_ms");
            if (wait_v) {
                uint64_t wv = 0;
                if (json_get_u64(wait_v, &wv) != 0 || wv > 0xffffffffULL)
                    LOG_WRN("JSON: invalid reorder rule max_wait_ms; ignoring");
                else if (wv == 0)
                    LOG_WRN("JSON: reorder rule max_wait_ms=0 unsupported; use "
                            "profile=default_udp for pass-through; ignoring");
                else
                    rule->explicit_wait_ms = (uint32_t)wv;
            }

            yyjson_val *cap_v = yyjson_obj_get(obj, "cap_packets");
            if (cap_v) {
                uint64_t cv = 0;
                if (json_get_u64(cap_v, &cv) != 0 || cv > 0xffffffffULL)
                    LOG_WRN("JSON: invalid reorder rule cap_packets; ignoring");
                else if (!mqvpn_reorder_cap_is_valid((uint32_t)cv))
                    LOG_WRN("JSON: reorder rule cap_packets must be a non-zero power "
                            "of two; ignoring");
                else
                    rule->explicit_cap = (uint32_t)cv;
            }
        }
    }

    return 0;
}

/* Handle a key=value pair in the given section; sets *bad on a value that
 * must fail the load. */
static void
handle_kv(mqvpn_file_config_t *cfg, int section, const char *key, const char *val,
          int lineno, const char *path, int *bad)
{
    /* A Pin outside [Server] would be dropped as an unknown key and the
     * client would connect unpinned: fail the load instead. */
    if (strcasecmp(key, "Pin") == 0 && section != SEC_SERVER) {
        LOG_ERR("%s:%d: invalid Pin: it belongs in [Server]", path, lineno);
        *bad = 1;
        return;
    }

    /* Complex keys first (lists / repeated keys / rule slots). */
    switch (section) {
    case SEC_INTERFACE:
        if (strcasecmp(key, "DNS") == 0) {
            parse_dns_list(cfg, val);
            return;
        }
        break;
    case SEC_AUTH:
        if (strcasecmp(key, "User") == 0) {
            if (parse_user_pair(cfg, val, lineno, path) < 0) *bad = 1;
            return;
        }
        break;
    case SEC_MULTIPATH:
        if (strcasecmp(key, "Path") == 0 || strcasecmp(key, "BackupPath") == 0) {
            if (cfg->n_paths < MQVPN_CONFIG_MAX_PATHS) {
                snprintf(cfg->paths[cfg->n_paths], sizeof(cfg->paths[0]), "%s", val);
                cfg->path_backup[cfg->n_paths] = strcasecmp(key, "BackupPath") == 0;
                cfg->n_paths++;
            } else {
                LOG_WRN("%s:%d: max %d paths supported, ignoring '%s'", path, lineno,
                        MQVPN_CONFIG_MAX_PATHS, val);
            }
            return;
        }
        if (strcasecmp(key, "RedundantPorts") == 0) {
            set_redundant_ports(cfg, val);
            return;
        }
        break;
    case SEC_REORDER_RULE: {
        /* Keys fill the rule slot pushed by reorder_rule_begin() on section
         * entry. An over-cap [ReorderRule] is demoted to SEC_NONE at section
         * entry, so its keys never reach this case. This n_rules==0 guard only
         * defends against a [ReorderRule] key arriving with no slot ever pushed
         * (e.g. a key before the first section header). */
        if (cfg->reorder.n_rules == 0) return;
        mqvpn_reorder_rule_t *rule = &cfg->reorder.rules[cfg->reorder.n_rules - 1];
        if (strcasecmp(key, "Proto") == 0) {
            uint8_t p = 0;
            if (parse_reorder_proto(val, &p) < 0)
                LOG_WRN("%s:%d: invalid [ReorderRule] Proto '%s'", path, lineno, val);
            else
                rule->proto = p;
        } else if (strcasecmp(key, "Port") == 0) {
            uint32_t v = 0;
            if (parse_u32_strict(val, &v) < 0 || v > 0xffff)
                LOG_WRN("%s:%d: invalid [ReorderRule] Port '%s'", path, lineno, val);
            else
                rule->port = (uint16_t)v;
        } else if (strcasecmp(key, "Profile") == 0) {
            mqvpn_reorder_profile_t prof = MQVPN_RPROF_QUIC_BULK;
            if (parse_reorder_profile(val, &prof) < 0)
                LOG_WRN("%s:%d: invalid [ReorderRule] Profile '%s'", path, lineno, val);
            else
                rule->profile = prof;
        } else if (strcasecmp(key, "MaxWaitMs") == 0) {
            uint32_t v = 0;
            if (parse_u32_strict(val, &v) < 0)
                LOG_WRN("%s:%d: invalid [ReorderRule] MaxWaitMs '%s'", path, lineno, val);
            else if (v == 0)
                /* per-rule wait=0 is unsupported; pass-through is expressed via
                 * Profile=default_udp. Leave explicit_wait_ms unset. */
                LOG_WRN("%s:%d: [ReorderRule] MaxWaitMs=0 unsupported; use "
                        "Profile=default_udp for pass-through; ignoring",
                        path, lineno);
            else
                rule->explicit_wait_ms = v;
        } else if (strcasecmp(key, "CapPackets") == 0) {
            uint32_t v = 0;
            if (parse_u32_strict(val, &v) < 0)
                LOG_WRN("%s:%d: invalid [ReorderRule] CapPackets '%s'", path, lineno,
                        val);
            else if (!mqvpn_reorder_cap_is_valid(v))
                LOG_WRN("%s:%d: [ReorderRule] CapPackets '%s' must be a non-zero power "
                        "of two; ignoring",
                        path, lineno, val);
            else
                rule->explicit_cap = v;
        } else {
            LOG_WRN("%s:%d: unknown key '%s' in [ReorderRule]", path, lineno, key);
        }
        return;
    }
    case SEC_HYBRID: {
        /* EgressAllow/EgressDeny are hand-coded like [Auth] User: repeated
         * keys append to a list rather than mapping to one scalar field. A
         * malformed entry (bad CIDR syntax) or an over-cap entry is
         * skipped with a warning — it does not abort the whole config
         * load, same tolerance as an invalid [Auth] User line. */
        int is_allow = strcasecmp(key, "EgressAllow") == 0;
        int is_deny = strcasecmp(key, "EgressDeny") == 0;
        if (!is_allow && !is_deny) break;

        mqvpn_cidr_entry_t entry;
        if (mqvpn_parse_cidr(val, &entry) < 0) {
            LOG_WRN("%s:%d: invalid [Hybrid] %s '%s'", path, lineno, key, val);
            return;
        }

        int *n = is_allow ? &cfg->hybrid.n_egress_allow : &cfg->hybrid.n_egress_deny;
        mqvpn_cidr_entry_t *list =
            is_allow ? cfg->hybrid.egress_allow : cfg->hybrid.egress_deny;
        if (*n >= MQVPN_EGRESS_ACL_MAX) {
            LOG_WRN("%s:%d: max %d %s entries supported, ignoring '%s'", path, lineno,
                    MQVPN_EGRESS_ACL_MAX, key, val);
            return;
        }
        list[(*n)++] = entry;
        return;
    }
    case SEC_NONE:
        LOG_WRN("%s:%d: key '%s' outside any section", path, lineno, key);
        return;
    default: break;
    }

    /* Scalar keys via the descriptor table. */
    int rc = cfg_key_apply_ini(cfg, section, key, val, lineno, path);
    if (rc < 0) *bad = 1;
    if (rc) return;

    LOG_WRN("%s:%d: unknown key '%s' in [%s]", path, lineno, key, section_name(section));
}

int
mqvpn_config_load_json_filecfg(mqvpn_file_config_t *cfg, const char *json_text)
{
    if (!cfg || !json_text) return -1;

    yyjson_read_err err;
    yyjson_doc *doc = yyjson_read_opts((char *)json_text, strlen(json_text),
                                       YYJSON_READ_NOFLAG, NULL, &err);
    if (!doc) {
        LOG_ERR("config: invalid JSON: %s at byte %zu", err.msg, err.pos);
        return -1;
    }

    int rc = -1;
    yyjson_val *root = yyjson_doc_get_root(doc);
    if (!yyjson_is_obj(root)) {
        LOG_ERR("config: JSON root must be an object");
        goto out;
    }

    yyjson_val *v = NULL;
    char s32[32];

    size_t ki, kmax;
    yyjson_val *kk, *kv;
    yyjson_obj_foreach(root, ki, kmax, kk, kv)
    {
        (void)kv;
        if (mqvpn_pin_key_is_miscased(yyjson_get_str(kk))) {
            LOG_ERR("JSON: invalid pin key '%s'; write it as \"pin\"",
                    yyjson_get_str(kk));
            goto out;
        }
    }

    /* Mode has no INI counterpart (INI infers from Listen/Address). */
    if (json_copy_str(yyjson_obj_get(root, "mode"), s32, sizeof(s32)) == 0) {
        if (strcasecmp(s32, "server") == 0)
            cfg->is_server = 1;
        else if (strcasecmp(s32, "client") == 0)
            cfg->is_server = 0;
    }

    /* [Reorder] equivalent: a "reorder" object holding the same flat scalar
     * knobs as the INI section (snake_case), plus a "reorder_rules" array of
     * {proto, port, profile} objects. Rule proto/profile go through the SAME
     * mappers (parse_reorder_proto/profile) as the INI path so the two surfaces
     * produce identical mqvpn_reorder_config_t.
     * Numeric ranges mirror the INI parser; the cross-side invariants
     * (cap power-of-two, ingress < egress) are enforced by
     * mqvpn_reorder_config_validate() at apply time, not here. Unknown sub-keys
     * are simply not found (forward-compat). eval_force_no_demotion is
     * deliberately NOT parseable (internal/test knob, same as INI). A
     * non-object "reorder" value is treated as absent. */
    yyjson_val *ro = yyjson_obj_get(root, "reorder");
    if (!yyjson_is_obj(ro)) ro = NULL;

    /* [Hybrid] equivalent: a "hybrid" object holding the same flat scalar knobs
     * as the INI section (snake_case). Non-object is absent, like "reorder". */
    yyjson_val *hy = yyjson_obj_get(root, "hybrid");
    if (!yyjson_is_obj(hy)) hy = NULL;

    /* [Advanced] equivalent: an "advanced" object holding the same flat
     * scalar knobs as the INI section (snake_case). Non-object is absent,
     * like "reorder"/"hybrid". */
    yyjson_val *adv = yyjson_obj_get(root, "advanced");
    if (!yyjson_is_obj(adv)) adv = NULL;

    /* All scalar keys — one walk of the shared descriptor table. */
    if (cfg_key_apply_json(cfg, root, ro, hy, adv) < 0) goto out;

    /* [Hybrid] EgressAllow/EgressDeny — hand-coded like "users" below,
     * looked up in the "hybrid" object like every other hybrid key. */
    v = yyjson_obj_get(hy, "egress_allow");
    if (v && json_read_cidr_array(cfg->hybrid.egress_allow, MQVPN_EGRESS_ACL_MAX,
                                  &cfg->hybrid.n_egress_allow, v) < 0)
        goto out;

    v = yyjson_obj_get(hy, "egress_deny");
    if (v && json_read_cidr_array(cfg->hybrid.egress_deny, MQVPN_EGRESS_ACL_MAX,
                                  &cfg->hybrid.n_egress_deny, v) < 0)
        goto out;

    v = yyjson_obj_get(root, "redundant_ports");
    if (v) {
        char rp[1024] = "";
        /* json_copy_str truncates silently: a full buffer means too long. */
        if (json_copy_str(v, rp, sizeof(rp)) != 0 ||
            yyjson_get_len(v) >= sizeof(rp) - 1) {
            store_redundant_ports(cfg, rp); /* may be partial/empty; message only */
            cfg->redundant_ports_err = 1;
        } else {
            set_redundant_ports(cfg, trim(rp));
        }
    }

    char dns_buf[MQVPN_CONFIG_MAX_DNS][64];
    int n_dns = 0;
    v = yyjson_obj_get(root, "dns");
    if (v && json_read_string_array(v, (char *)dns_buf, sizeof(dns_buf[0]),
                                    MQVPN_CONFIG_MAX_DNS, &n_dns) == 0) {
        cfg->n_dns = 0;
        for (int i = 0; i < n_dns; i++) {
            snprintf(cfg->dns_servers[cfg->n_dns], sizeof(cfg->dns_servers[cfg->n_dns]),
                     "%s", dns_buf[i]);
            cfg->n_dns++;
        }
    }

    char path_buf[MQVPN_CONFIG_MAX_PATHS][MQVPN_CONFIG_IFNAME_MAX];
    int n_paths = 0;
    v = yyjson_obj_get(root, "paths");
    if (v && json_read_string_array(v, (char *)path_buf, sizeof(path_buf[0]),
                                    MQVPN_CONFIG_MAX_PATHS, &n_paths) == 0) {
        cfg->n_paths = 0;
        for (int i = 0; i < n_paths; i++) {
            snprintf(cfg->paths[cfg->n_paths], sizeof(cfg->paths[cfg->n_paths]), "%.*s",
                     (int)(sizeof(cfg->paths[cfg->n_paths]) - 1), path_buf[i]);
            cfg->path_backup[cfg->n_paths] = 0;
            cfg->n_paths++;
        }
    }
    /* "backup_paths" come after "paths", flagged as backups. */
    n_paths = 0;
    v = yyjson_obj_get(root, "backup_paths");
    if (v && json_read_string_array(v, (char *)path_buf, sizeof(path_buf[0]),
                                    MQVPN_CONFIG_MAX_PATHS, &n_paths) == 0) {
        if (!yyjson_obj_get(root, "paths")) cfg->n_paths = 0;
        for (int i = 0; i < n_paths && cfg->n_paths < MQVPN_CONFIG_MAX_PATHS; i++) {
            snprintf(cfg->paths[cfg->n_paths], sizeof(cfg->paths[cfg->n_paths]), "%.*s",
                     (int)(sizeof(cfg->paths[cfg->n_paths]) - 1), path_buf[i]);
            cfg->path_backup[cfg->n_paths] = 1;
            cfg->n_paths++;
        }
    }

    v = yyjson_obj_get(root, "users");
    if (v && json_read_users(cfg, v) < 0) {
        LOG_ERR("config: invalid \"users\": use an array of \"name:key[:ip]\" or "
                "{\"name\":...,\"key\":...,\"ip\":...} entries, with names up to 63 "
                "bytes and ip an IPv4 address");
        goto out;
    }

    v = yyjson_obj_get(root, "reorder_rules");
    if (v && json_read_reorder_rules(cfg, v) < 0) goto out;

    rc = 0;
out:
    yyjson_doc_free(doc);
    return rc;
}

int
mqvpn_config_win_tun_name_ok(const char *name)
{
    return strchr(name, '"') == NULL;
}

int
mqvpn_config_dns_server_ok(const char *addr)
{
    unsigned char a[16];
    /* macOS inet_pton() takes a zone ("fe80::1%en0"); glibc and Windows do not */
    if (strchr(addr, '%')) return 0;
    return inet_pton(AF_INET, addr, a) == 1 || inet_pton(AF_INET6, addr, a) == 1;
}

/* Split "host:port" or "[host]:port" (IPv6 bracket form). Pure — no I/O.
 * Returns 0 on success, -1 on malformed input.
 */
int
mqvpn_parse_host_port(const char *str, char *host, size_t host_len, int *port)
{
    if (!str || !host || !port || host_len == 0) return -1;
    const char *port_start;
    if (str[0] == '[') {
        const char *close = strchr(str, ']');
        if (!close || close[1] != ':') return -1;
        size_t hlen = (size_t)(close - str - 1);
        if (hlen == 0 || hlen >= host_len) return -1;
        memcpy(host, str + 1, hlen);
        host[hlen] = '\0';
        port_start = close + 2;
    } else {
        const char *colon = strrchr(str, ':');
        if (!colon || colon == str) return -1;
        size_t hlen = (size_t)(colon - str);
        if (hlen >= host_len) return -1;
        memcpy(host, str, hlen);
        host[hlen] = '\0';
        port_start = colon + 1;
    }
    /* Reject leading whitespace and sign prefix that strtol would otherwise
     * silently accept. Port must be a bare unsigned decimal. */
    if (!isdigit((unsigned char)*port_start)) return -1;
    char *end;
    errno = 0;
    long p = strtol(port_start, &end, 10);
    if (errno == ERANGE || *end != '\0' || p <= 0 || p > 65535) return -1;
    *port = (int)p;
    return 0;
}

int
mqvpn_resolve_control_endpoint(const char *file_listen, const char *cli_addr,
                               int cli_port, int cli_port_set, char *addr_buf,
                               size_t addr_buf_len, const char **out_addr, int *out_port)
{
    if (!addr_buf || addr_buf_len == 0 || !out_addr || !out_port) return -1;
    *out_addr = NULL;
    *out_port = 0;
    addr_buf[0] = '\0';

    /* Step 1: INI base. */
    if (file_listen && file_listen[0] != '\0') {
        int port_buf = 0;
        if (mqvpn_parse_host_port(file_listen, addr_buf, addr_buf_len, &port_buf) < 0) {
            return -1;
        }
        *out_addr = addr_buf;
        *out_port = port_buf;
    }

    /* Step 2: per-field CLI overrides. */
    if (cli_addr != NULL) *out_addr = cli_addr;
    if (cli_port_set) *out_port = cli_port; /* 0 means explicit disable */

    return 0;
}

/* ---- public API ---- */

void
mqvpn_config_defaults(mqvpn_file_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->tun_name, sizeof(cfg->tun_name), "mqvpn0");
    snprintf(cfg->log_level, sizeof(cfg->log_level), "info");
    snprintf(cfg->listen, sizeof(cfg->listen), "0.0.0.0:443");
    snprintf(cfg->subnet, sizeof(cfg->subnet), "10.0.0.0/24");
    snprintf(cfg->cert_file, sizeof(cfg->cert_file), "server.crt");
    snprintf(cfg->key_file, sizeof(cfg->key_file), "server.key");
    /* the library's defaults (mqvpn_config_rules.h), as names */
    snprintf(cfg->scheduler, sizeof(cfg->scheduler), "%s",
             mqvpn_sched_to_name(MQVPN_SCHEDULER_DEFAULT));
    snprintf(cfg->cc, sizeof(cfg->cc), "%s", mqvpn_cc_to_name(MQVPN_CC_DEFAULT));
    snprintf(cfg->reinjection, sizeof(cfg->reinjection), "%s",
             mqvpn_reinj_to_name(MQVPN_REINJECTION_DEFAULT));
    cfg->client_mgmt_socket_mode = 0660;
    cfg->reinjection_srtt_factor_pct = MQVPN_REINJ_SRTT_FACTOR_PCT_DEFAULT;
    cfg->reinjection_hard_deadline_ms = MQVPN_REINJ_HARD_DEADLINE_MS_DEFAULT;
    cfg->reinjection_deadline_lower_bound_ms =
        MQVPN_REINJ_DEADLINE_LOWER_BOUND_MS_DEFAULT;
    cfg->max_clients = MQVPN_MAX_CLIENTS_DEFAULT;
    cfg->reconnect = MQVPN_RECONNECT_DEFAULT;
    cfg->reconnect_interval = MQVPN_RECONNECT_INTERVAL_SEC_DEFAULT;
    cfg->manage_routes = 1;
    cfg->redundant_dedup = 1;
    cfg->udp_gso = MQVPN_UDP_GSO_DEFAULT;
    cfg->udp_gro = 1;
    cfg->tun_offload = 1;
    cfg->tun_gro = 1;
    cfg->bbr2_fast_convergence = MQVPN_BBR2_FAST_CONVERGENCE_DEFAULT;
    cfg->bbr2_rttvar_compensation = MQVPN_BBR2_RTTVAR_COMPENSATION_DEFAULT;
    mqvpn_reorder_config_default(&cfg->reorder); /* §16: reorder defaults (mode OFF) */
    mqvpn_hybrid_config_default(&cfg->hybrid);   /* H1: hybrid defaults (disabled) */
}

int
mqvpn_config_load(mqvpn_file_config_t *cfg, const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        LOG_ERR("config: cannot open '%s': %m", path);
        return -1;
    }

    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    long sz = ftell(fp);
    if (sz < 0) {
        fclose(fp);
        return -1;
    }
    rewind(fp);

    char *buf = malloc((size_t)sz + 1);
    if (!buf) {
        fclose(fp);
        return -1;
    }

    size_t got = fread(buf, 1, (size_t)sz, fp);
    if (ferror(fp)) {
        LOG_ERR("config: cannot read '%s': %m", path);
        fclose(fp);
        free(buf);
        return -1;
    }
    fclose(fp);
    buf[got] = '\0';

    /* Reject a truncated C string before either parser can apply any keys. */
    if (strlen(buf) != got) {
        LOG_ERR("%s: contains a NUL byte at offset %zu; save the file as UTF-8 "
                "(not UTF-16)",
                path, strlen(buf));
        free(buf);
        return -1;
    }
    char *start = buf;
    if (got >= 3 && memcmp(start, "\xef\xbb\xbf", 3) == 0) start += 3;
    const char *s = start;
    while (*s && isspace((unsigned char)*s))
        s++;

    if (*s == '{') {
        int rc = mqvpn_config_load_json_filecfg(cfg, s);
        free(buf);
        return rc;
    }

    int lineno = 0;
    int section = SEC_NONE;
    int bad = 0;
    for (char *line = start, *next; line; line = next) {
        next = strchr(line, '\n');
        if (next) *next++ = '\0';
        lineno++;
        char *t = trim(line);

        if (*t == '\0' || *t == '#' || *t == ';') {
            continue;
        }

        if (*t == '[') {
            char *end = strchr(t, ']');
            if (!end) {
                LOG_WRN("%s:%d: malformed section header", path, lineno);
                section = SEC_NONE;
                continue;
            }
            *end = '\0';
            int sec = parse_section(t + 1);
            if (sec < 0) {
                LOG_WRN("%s:%d: unknown section '%s'", path, lineno, t + 1);
                section = SEC_NONE;
            } else {
                section = sec;
                /* Each [ReorderRule] occurrence pushes a fresh rule slot that
                 * its keys then fill (mirrors WireGuard repeated [Peer]). */
                if (section == SEC_REORDER_RULE) {
                    /* On over-cap the slot push fails; drop the section so its
                     * keys fall through to SEC_NONE handling instead of writing
                     * to the last accepted rule slot. */
                    if (reorder_rule_begin(cfg, lineno, path) < 0) {
                        section = SEC_NONE;
                    }
                }
            }
            continue;
        }

        char *eq = strchr(t, '=');
        if (!eq) {
            LOG_WRN("%s:%d: malformed line (no '=')", path, lineno);
            continue;
        }
        *eq = '\0';
        handle_kv(cfg, section, trim(t), trim(eq + 1), lineno, path, &bad);
    }

    free(buf);
    return bad ? -1 : 0;
}
