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
#  include "mgmt_provider_common.h"
#  include "vpn_client.h"

#  include <stdio.h>
#  include <string.h>

static int
prov_client_state(void *ctx, mqvpn_client_state_t *out)
{
    return mgmt_prov_client_state(((platform_win_ctx_t *)ctx)->client, out);
}

static int
prov_stats(void *ctx, mqvpn_stats_t *out)
{
    return mgmt_prov_stats(((platform_win_ctx_t *)ctx)->client, out);
}

static int
prov_paths(void *ctx, mqvpn_path_info_t *out, int max, int *n)
{
    return mgmt_prov_paths(((platform_win_ctx_t *)ctx)->client, out, max, n);
}

static int
prov_path_stats(void *ctx, mqvpn_client_path_stats_t *out, size_t stride, int max, int *n)
{
    return mgmt_prov_path_stats(((platform_win_ctx_t *)ctx)->client, out, stride, max, n);
}

static int
prov_reorder_stats(void *ctx, mgmt_reorder_stats_t *out)
{
    return mgmt_prov_reorder_stats(((platform_win_ctx_t *)ctx)->client, out);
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

static int
prov_snapshot(void *ctx, mgmt_snapshot_t *out)
{
    platform_win_ctx_t *p = ctx;
    uint64_t now_ms = mgmt_obs_now_ms();

    out->pid = (int64_t)GetCurrentProcessId();
    mgmt_prov_fill_session(out, &p->obs, p->cfg, mgmt_obs_mono_ms(), now_ms);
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
    mgmt_prov_set_flag(&out->routes_managed, p->manage_routes);
    mgmt_prov_set_flag(&out->routes_applied, p->routing_configured);
    mgmt_prov_set_flag(&out->dns_managed, p->n_dns > 0);
    mgmt_prov_set_flag(&out->dns_applied, p->dns_configured);
    mgmt_prov_set_flag(&out->killswitch_enabled, p->killswitch_enabled);
    mgmt_prov_set_flag(&out->killswitch_active, p->killswitch_active);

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
