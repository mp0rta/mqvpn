// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mgmt_provider_win.c — the management endpoint's view of a Windows client.
 * Every op looks p->client up when it is called: nothing here keeps a
 * mqvpn_client_t *, which is destroyed and recreated across a session.
 */

#ifdef _WIN32

#  include "platform_internal_win.h"
#  include "mgmt_provider.h"
#  include "mgmt_obs.h"
#  include "mqvpn_internal.h"
#  include "mqvpn_sched_names.h"
#  include "vpn_client.h"

#  include <stdio.h>
#  include <string.h>

static int
prov_client_state(void *ctx, mqvpn_client_state_t *out)
{
    platform_win_ctx_t *p = ctx;
    if (!p->client) return MGMT_PROV_UNAVAILABLE;
    *out = mqvpn_client_get_state(p->client);
    return MGMT_PROV_OK;
}

static int
prov_stats(void *ctx, mqvpn_stats_t *out)
{
    platform_win_ctx_t *p = ctx;
    if (!p->client) return MGMT_PROV_UNAVAILABLE;
    return mqvpn_client_get_stats(p->client, out) == MQVPN_OK ? MGMT_PROV_OK
                                                              : MGMT_PROV_UNAVAILABLE;
}

static int
prov_paths(void *ctx, mqvpn_path_info_t *out, int max, int *n)
{
    platform_win_ctx_t *p = ctx;
    if (!p->client) return MGMT_PROV_UNAVAILABLE;
    return mqvpn_client_get_paths(p->client, out, max, n) == MQVPN_OK
               ? MGMT_PROV_OK
               : MGMT_PROV_UNAVAILABLE;
}

static int
prov_path_stats(void *ctx, mqvpn_client_path_stats_t *out, size_t stride, int max, int *n)
{
    platform_win_ctx_t *p = ctx;
    if (!p->client) return MGMT_PROV_UNAVAILABLE;
    return mqvpn_client_get_path_stats(p->client, out, stride, max, n) == MQVPN_OK
               ? MGMT_PROV_OK
               : MGMT_PROV_UNAVAILABLE;
}

static int
prov_reorder_stats(void *ctx, mgmt_reorder_stats_t *out)
{
    platform_win_ctx_t *p = ctx;
    mqvpn_reorder_stats_t rs;
    if (!p->client) return MGMT_PROV_UNAVAILABLE;
    if (mqvpn_client_get_reorder_stats(p->client, &rs) < 0) return MGMT_PROV_UNAVAILABLE;
    out->delivered = rs.delivered_count;
    out->too_late_drop = rs.too_late_drop_count;
    out->duplicate_drop = rs.duplicate_drop_count;
    out->per_flow_limit_drop = rs.per_flow_limit_drop_count;
    out->pool_drop = rs.pool_drop_count;
    out->reset_discard = rs.reset_discard_count;
    out->gap = rs.gap_count;
    out->gap_filled = rs.gap_filled_count;
    out->gap_timeout = rs.gap_timeout_count;
    out->gap_overflow = rs.gap_overflow_count;
    out->gap_demote = rs.gap_demote_count;
    out->gap_reset = rs.gap_reset_count;
    out->ack_demote = rs.ack_demote_count;
    out->window_slide = rs.window_slide_count;
    out->residence_max_us = rs.residence_max_us;
    out->buffered_p50_ms = mqvpn_reorder_latency_buffered_percentile(&rs, 0.50);
    out->buffered_p99_ms = mqvpn_reorder_latency_buffered_percentile(&rs, 0.99);
    return MGMT_PROV_OK;
}

/* An ANSI-code-page string (adapter names come from the configuration, command line or
 * file, and are only passed to Wintun) as UTF-8; "" when it is not valid in that code
 * page or does not fit dst. */
void
mgmt_win_acp_to_utf8(const char *src, char *dst, size_t dstlen)
{
    WCHAR w[IFNAMSIZ];
    dst[0] = '\0';
    if (!src[0]) return;
    if (MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, src, -1, w, (int)IFNAMSIZ) == 0)
        return;
    if (WideCharToMultiByte(CP_UTF8, 0, w, -1, dst, (int)dstlen, NULL, NULL) == 0)
        dst[0] = '\0';
}

/* "a.b.c.d:port" or "[v6]:port"; "" when the socket has no usable address. */
static void
fmt_local_address(SOCKET sock, char *buf, size_t len)
{
    struct sockaddr_storage ss;
    int sl = (int)sizeof(ss);
    char host[INET6_ADDRSTRLEN];
    buf[0] = '\0';
    if (sock == INVALID_SOCKET || getsockname(sock, (struct sockaddr *)&ss, &sl) != 0)
        return;
    if (ss.ss_family == AF_INET6) {
        const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)&ss;
        if (!inet_ntop(AF_INET6, &a6->sin6_addr, host, sizeof(host))) return;
        snprintf(buf, len, "[%s]:%u", host, (unsigned)ntohs(a6->sin6_port));
    } else if (ss.ss_family == AF_INET) {
        const struct sockaddr_in *a4 = (const struct sockaddr_in *)&ss;
        if (!inet_ntop(AF_INET, &a4->sin_addr, host, sizeof(host))) return;
        snprintf(buf, len, "%s:%u", host, (unsigned)ntohs(a4->sin_port));
    }
}

static void
set_flag(mgmt_bool_field_t *f, int v)
{
    f->state = MGMT_FIELD_SET;
    f->value = v != 0;
}

static int
prov_snapshot(void *ctx, mgmt_snapshot_t *out)
{
    platform_win_ctx_t *p = ctx;
    const mqvpn_client_cfg_t *cfg = p->cfg;
    mgmt_obs_t *o = &p->obs;

    out->pid = (int64_t)GetCurrentProcessId();
    mgmt_obs_times_t times;
    out->now_ms = mgmt_obs_now_ms();
    mgmt_obs_times(o, mgmt_obs_mono_ms(), out->now_ms, &times);
    out->process_uptime_ms = times.process_uptime_ms;
    out->session_uptime_ms = times.session_uptime_ms;
    out->connected_at_ms = times.connected_at_ms;
    out->reconnect_count = o->reconnect_count;
    out->last_error_code = o->last_error_code;
    if (o->last_error_code)
        snprintf(out->last_error, sizeof(out->last_error), "%s",
                 mqvpn_error_string((mqvpn_error_t)o->last_error_code));
    out->next_retry_at_ms = times.next_retry_at_ms;

    snprintf(out->scheduler_requested, sizeof(out->scheduler_requested), "%s",
             mqvpn_sched_to_name((mqvpn_scheduler_t)cfg->scheduler));
    if (o->has_server_scheduler)
        snprintf(out->scheduler_applied, sizeof(out->scheduler_applied), "%s",
                 mqvpn_sched_to_name((mqvpn_scheduler_t)o->server_scheduler));
    snprintf(out->congestion_control, sizeof(out->congestion_control), "%s",
             mqvpn_cc_to_name((mqvpn_cc_t)cfg->cc));

    snprintf(out->server_host, sizeof(out->server_host), "%s", cfg->server_addr);
    out->server_port = cfg->server_port;
    /* client_session_start() fills server_ip_str whether or not routes are managed */
    snprintf(out->server_resolved, sizeof(out->server_resolved), "%s", p->server_ip_str);

    mgmt_win_acp_to_utf8(p->tun.name, out->tun_name, sizeof(out->tun_name));
    out->tun_up = p->tun_up;
    if (p->tun_up) {
        out->tun_mtu = p->tun.mtu;
        inet_ntop(AF_INET, &p->tun.addr, out->tun_ipv4, sizeof(out->tun_ipv4));
        if (p->tun.has_v6)
            inet_ntop(AF_INET6, &p->tun.addr6, out->tun_ipv6, sizeof(out->tun_ipv6));
    }
    set_flag(&out->routes_managed, p->manage_routes);
    set_flag(&out->routes_applied, p->routing_configured);
    set_flag(&out->dns_managed, p->n_dns > 0);
    set_flag(&out->dns_applied, p->dns_configured);
    set_flag(&out->killswitch_enabled, p->killswitch_enabled);
    set_flag(&out->killswitch_active, p->killswitch_active);

    for (int i = 0; i < p->n_paths && out->n_paths < MQVPN_MAX_PATHS; i++) {
        const platform_path_t *s = &p->paths[i];
        mgmt_path_snapshot_t *d;
        if (s->handle < 0) continue;
        d = &out->paths[out->n_paths++];
        d->handle = s->handle;
        mgmt_win_acp_to_utf8(s->iface, d->iface, sizeof(d->iface));
        fmt_local_address(s->sock, d->local_address, sizeof(d->local_address));
    }
    return MGMT_PROV_OK;
}

void
mgmt_provider_win_init(mgmt_provider_t *out, platform_win_ctx_t *p,
                       const mqvpn_client_cfg_t *cfg)
{
    p->cfg = cfg;
    memset(out, 0, sizeof(*out));
    out->ctx = p;
    out->snapshot = prov_snapshot;
    out->client_state = prov_client_state;
    out->stats = prov_stats;
    out->paths = prov_paths;
    out->path_stats = prov_path_stats;
    out->reorder_stats = prov_reorder_stats;
}

#endif /* _WIN32 */
