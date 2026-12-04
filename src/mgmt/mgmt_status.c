// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "mgmt_dispatch.h"

#include "cmp_error.h"

#include <stdio.h>
#include <string.h>

/* Days since 1970-01-01 -> y/m/d (Hinnant's civil_from_days): no gmtime, so
 * the same code builds on POSIX and MSVC. */
void
mgmt_fmt_utc_ms(uint64_t ms, char *buf, size_t len)
{
    int64_t days = (int64_t)(ms / 86400000ULL);
    uint32_t rem = (uint32_t)(ms % 86400000ULL);
    int64_t z = days + 719468;
    int64_t era = z / 146097;
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    int d = (int)(doy - (153 * mp + 2) / 5 + 1);
    int m = (int)(mp < 10 ? mp + 3 : mp - 9);
    int64_t y = yoe + era * 400 + (m <= 2);
    snprintf(buf, len, "%04d-%02d-%02dT%02u:%02u:%02u.%03uZ", (int)y, m, d,
             rem / 3600000u, rem / 60000u % 60u, rem / 1000u % 60u, rem % 1000u);
}

bool
mgmt_add_traffic(yyjson_mut_doc *d, yyjson_mut_val *o, const mqvpn_stats_t *st)
{
    return yyjson_mut_obj_add_uint(d, o, "rx_bytes", st->bytes_rx) &&
           yyjson_mut_obj_add_uint(d, o, "tx_bytes", st->bytes_tx) &&
           yyjson_mut_obj_add_uint(d, o, "dgram_sent", st->dgram_sent) &&
           yyjson_mut_obj_add_uint(d, o, "dgram_recv", st->dgram_recv) &&
           yyjson_mut_obj_add_uint(d, o, "dgram_lost", st->dgram_lost) &&
           yyjson_mut_obj_add_uint(d, o, "dgram_acked", st->dgram_acked);
}

/* Strict UTF-8 (RFC 3629): no overlongs, surrogates, > U+10FFFF or truncated tails. */
bool
mgmt_utf8_valid(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        if (*p < 0x80) {
            p++;
            continue;
        }
        int n;
        unsigned char lo = 0x80, hi = 0xBF;
        if (*p >= 0xC2 && *p <= 0xDF) {
            n = 1;
        } else if (*p >= 0xE0 && *p <= 0xEF) {
            n = 2;
            if (*p == 0xE0) lo = 0xA0;
            if (*p == 0xED) hi = 0x9F;
        } else if (*p >= 0xF0 && *p <= 0xF4) {
            n = 3;
            if (*p == 0xF0) lo = 0x90;
            if (*p == 0xF4) hi = 0x8F;
        } else {
            return false;
        }
        p++;
        for (int i = 0; i < n; i++, p++, lo = 0x80, hi = 0xBF)
            if (*p < lo || *p > hi)
                return false; /* also catches the NUL of a truncated tail */
    }
    return true;
}

/* A string that is not valid UTF-8 reads as "" (yyjson refuses to write it). */
bool
mgmt_add_str(yyjson_mut_doc *d, yyjson_mut_val *o, const char *key, const char *s)
{
    return yyjson_mut_obj_add_strcpy(d, o, key, mgmt_utf8_valid(s) ? s : "");
}

/* "" or invalid UTF-8 -> null, else a copy of s. */
bool
mgmt_add_str_or_null(yyjson_mut_doc *d, yyjson_mut_val *o, const char *key, const char *s)
{
    return *s && mgmt_utf8_valid(s) ? yyjson_mut_obj_add_strcpy(d, o, key, s)
                                    : yyjson_mut_obj_add_null(d, o, key);
}

static bool
add_time_or_null(yyjson_mut_doc *d, yyjson_mut_val *o, const char *key, uint64_t ms)
{
    char b[32];
    if (!ms) return yyjson_mut_obj_add_null(d, o, key);
    mgmt_fmt_utc_ms(ms, b, sizeof(b));
    return yyjson_mut_obj_add_strcpy(d, o, key, b);
}

/* UNSUPPORTED -> key omitted, UNAVAILABLE -> null, SET -> bool. */
static bool
add_bool_field(yyjson_mut_doc *d, yyjson_mut_val *o, const char *key, mgmt_bool_field_t f)
{
    switch (f.state) {
    case MGMT_FIELD_SET: return yyjson_mut_obj_add_bool(d, o, key, f.value != 0);
    case MGMT_FIELD_UNAVAILABLE: return yyjson_mut_obj_add_null(d, o, key);
    default: return true;
    }
}

static yyjson_mut_val *
sub_obj(yyjson_mut_doc *d, yyjson_mut_val *parent, const char *key)
{
    yyjson_mut_val *o = yyjson_mut_obj(d);
    return o && yyjson_mut_obj_add_val(d, parent, key, o) ? o : NULL;
}

static bool
add_flag_pair(yyjson_mut_doc *d, yyjson_mut_val *parent, const char *key, const char *k1,
              mgmt_bool_field_t f1, const char *k2, mgmt_bool_field_t f2)
{
    yyjson_mut_val *o = sub_obj(d, parent, key);
    return o && add_bool_field(d, o, k1, f1) && add_bool_field(d, o, k2, f2);
}

/* mqvpn_client_state_t -> schema name (NULL = out of range). */
static const char *
session_state_name(mqvpn_client_state_t s)
{
    static const char *const names[MQVPN_STATE__COUNT] = {
        [MQVPN_STATE_IDLE] = "starting",
        [MQVPN_STATE_CONNECTING] = "connecting",
        [MQVPN_STATE_AUTHENTICATING] = "authenticating",
        [MQVPN_STATE_TUNNEL_READY] = "tunnel_ready",
        [MQVPN_STATE_ESTABLISHED] = "connected",
        [MQVPN_STATE_RECONNECTING] = "reconnecting",
        [MQVPN_STATE_CLOSED] = "closed",
    };
    return (int)s >= 0 && (int)s < MQVPN_STATE__COUNT ? names[s] : NULL;
}

static uint64_t
secs_between(uint64_t from_ms, uint64_t to_ms)
{
    return to_ms > from_ms ? (to_ms - from_ms) / 1000 : 0;
}

/* Wall-clock instant of a monotonic reading, relative to the snapshot's
 * (now_ms, mono_now_ms) pair; 0 = unset stays 0. Never returns 0 for a set
 * reading, so "unset" stays unambiguous. */
static uint64_t
wall_of_mono(const mgmt_snapshot_t *sn, uint64_t mono_ms)
{
    if (!mono_ms) return 0;
    if (mono_ms >= sn->mono_now_ms) return sn->now_ms + (mono_ms - sn->mono_now_ms);
    uint64_t ago = sn->mono_now_ms - mono_ms;
    return sn->now_ms > ago ? sn->now_ms - ago : 1;
}

#define OK_OR_OOM(x)                           \
    do {                                       \
        if (!(x)) return CMP_E_INTERNAL_ERROR; \
    } while (0)

int
mgmt_status_get(mgmt_call_t *c, yyjson_mut_val **result)
{
    const mgmt_provider_t *p = c->core->provider;
    if (!p || !p->snapshot) return CMP_E_UNAVAILABLE;
    mgmt_snapshot_t sn;         /* ~9 KiB */
    memset(&sn, 0, sizeof(sn)); /* a field the provider skips reads as ""/0/UNSUPPORTED */
    /* the contract says snapshot cannot fail: this branch is a provider bug */
    if (p->snapshot(p->ctx, &sn) != MGMT_PROV_OK) return CMP_E_UNAVAILABLE;

    /* no client yet (or no state op) reads as "starting", not as an error */
    mqvpn_client_state_t st = MQVPN_STATE_IDLE;
    if (p->client_state && p->client_state(p->ctx, &st) != MGMT_PROV_OK)
        st = MQVPN_STATE_IDLE;
    const char *state = session_state_name(st);
    if (!state) return CMP_E_INTERNAL_ERROR;

    yyjson_mut_doc *d = c->doc;
    yyjson_mut_val *r = yyjson_mut_obj(d);
    OK_OR_OOM(r);
    OK_OR_OOM(yyjson_mut_obj_add_str(d, r, "schema_version", "1.0"));
    char ts[32];
    mgmt_fmt_utc_ms(sn.now_ms, ts, sizeof(ts));
    OK_OR_OOM(yyjson_mut_obj_add_strcpy(d, r, "timestamp", ts));

    yyjson_mut_val *o = sub_obj(d, r, "client_process");
    OK_OR_OOM(o);
    OK_OR_OOM(yyjson_mut_obj_add_strcpy(d, o, "version", c->core->endpoint_version) &&
              yyjson_mut_obj_add_sint(d, o, "pid", sn.pid) &&
              yyjson_mut_obj_add_uint(d, o, "uptime_seconds",
                                      secs_between(sn.started_mono_ms, sn.mono_now_ms)) &&
              yyjson_mut_obj_add_str(d, o, "state", "running"));

    /* a retry time already past reads as now */
    uint64_t retry_mono = sn.next_retry_mono_ms && sn.next_retry_mono_ms < sn.mono_now_ms
                              ? sn.mono_now_ms
                              : sn.next_retry_mono_ms;
    int connected = st == MQVPN_STATE_ESTABLISHED;
    o = sub_obj(d, r, "session");
    OK_OR_OOM(o);
    OK_OR_OOM(
        yyjson_mut_obj_add_str(d, o, "state", state) &&
        yyjson_mut_obj_add_str(d, o, "health", connected ? "healthy" : "unknown") &&
        add_time_or_null(d, o, "connected_at", wall_of_mono(&sn, sn.connected_mono_ms)) &&
        yyjson_mut_obj_add_uint(d, o, "uptime_seconds",
                                sn.connected_mono_ms
                                    ? secs_between(sn.connected_mono_ms, sn.mono_now_ms)
                                    : 0) &&
        yyjson_mut_obj_add_uint(d, o, "reconnect_count", sn.reconnect_count) &&
        add_time_or_null(d, o, "next_retry_at",
                         st == MQVPN_STATE_RECONNECTING ? wall_of_mono(&sn, retry_mono)
                                                        : 0));
    if (sn.last_error_code == 0) {
        OK_OR_OOM(yyjson_mut_obj_add_null(d, o, "last_error"));
    } else {
        yyjson_mut_val *e = sub_obj(d, o, "last_error");
        OK_OR_OOM(e);
        int code = mgmt_error_from_mqvpn(sn.last_error_code);
        const char *msg = *sn.last_error ? sn.last_error : cmp_error_message(code);
        OK_OR_OOM(yyjson_mut_obj_add_sint(d, e, "code", code) &&
                  mgmt_add_str(d, e, "message", msg ? msg : ""));
    }

    o = sub_obj(d, r, "server");
    OK_OR_OOM(o);
    OK_OR_OOM(mgmt_add_str(d, o, "host", sn.server_host) &&
              yyjson_mut_obj_add_sint(d, o, "port", sn.server_port) &&
              mgmt_add_str_or_null(d, o, "resolved_address", sn.server_resolved) &&
              yyjson_mut_obj_add_bool(d, o, "authenticated",
                                      st == MQVPN_STATE_TUNNEL_READY || connected));

    o = sub_obj(d, r, "tunnel");
    OK_OR_OOM(o);
    OK_OR_OOM(mgmt_add_str(d, o, "name", sn.tun_name) &&
              yyjson_mut_obj_add_str(d, o, "state", sn.tun_up ? "up" : "down") &&
              yyjson_mut_obj_add_sint(d, o, "mtu", sn.tun_mtu) &&
              mgmt_add_str_or_null(d, o, "ipv4", sn.tun_ipv4) &&
              mgmt_add_str_or_null(d, o, "ipv6", sn.tun_ipv6) &&
              add_flag_pair(d, o, "routes", "managed", sn.routes_managed, "applied",
                            sn.routes_applied) &&
              add_flag_pair(d, o, "dns", "managed", sn.dns_managed, "applied",
                            sn.dns_applied) &&
              add_flag_pair(d, o, "kill_switch", "enabled", sn.killswitch_enabled,
                            "active", sn.killswitch_active));

    mqvpn_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    stats.struct_size = sizeof(stats);
    if (p->stats && p->stats(p->ctx, &stats) == MGMT_PROV_OK) {
        o = sub_obj(d, r, "traffic");
        OK_OR_OOM(o && mgmt_add_traffic(d, o, &stats));
    } else {
        OK_OR_OOM(yyjson_mut_obj_add_null(d, r, "traffic"));
    }

    /* one read feeds both the counts and the array; no client reads as no paths */
    yyjson_mut_val *paths = NULL;
    mgmt_path_counts_t cnt = {0, 0, 0};
    int rc = mgmt_paths_build_counted(c, &sn, &paths, &cnt);
    if (rc == CMP_E_UNAVAILABLE) {
        paths = yyjson_mut_arr(d);
        OK_OR_OOM(paths);
    } else if (rc) {
        return rc;
    }
    o = sub_obj(d, r, "multipath");
    OK_OR_OOM(o);
    yyjson_mut_val *sch = sub_obj(d, o, "scheduler");
    OK_OR_OOM(sch && mgmt_add_str_or_null(d, sch, "requested", sn.scheduler_requested) &&
              mgmt_add_str_or_null(d, sch, "applied", sn.scheduler_applied));
    OK_OR_OOM(mgmt_add_str(d, o, "congestion_control", sn.congestion_control) &&
              yyjson_mut_obj_add_sint(d, o, "configured_path_count", cnt.configured) &&
              yyjson_mut_obj_add_sint(d, o, "active_path_count", cnt.active) &&
              yyjson_mut_obj_add_sint(d, o, "standby_path_count", cnt.standby));

    OK_OR_OOM(yyjson_mut_obj_add_val(d, r, "paths", paths));
    *result = r;
    return 0;
}
