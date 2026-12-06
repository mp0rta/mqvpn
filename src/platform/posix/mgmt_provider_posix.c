// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mgmt_provider_posix.c — the management endpoint's view of a POSIX client.
 * Every op looks p->client up when it is called: nothing here keeps a
 * mqvpn_client_t *, which is destroyed and recreated across a session.
 */

#include "mgmt_provider.h"
#include "mgmt_obs.h"
#include "platform_internal.h"
#include "dns.h"
#include "mqvpn_internal.h"
#include "mgmt_provider_common.h"
#include "session_ctl.h"
#include "vpn_client.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const mqvpn_client_cfg_t *
prov_cfg(const platform_ctx_t *p)
{
    return p->sctl ? session_ctl_cfg(p->sctl) : p->cfg; /* macOS has no sctl yet */
}

static int
prov_client_state(void *ctx, mqvpn_client_state_t *out)
{
    platform_ctx_t *p = ctx;
    if (!p->client && prov_cfg(p)->client_mgmt_persistent) {
        *out = MQVPN_STATE_CLOSED; /* a persistent client between sessions */
        return MGMT_PROV_OK;
    }
    return mgmt_prov_client_state(p->client, out);
}

static int
prov_stats(void *ctx, mqvpn_stats_t *out)
{
    return mgmt_prov_stats(((platform_ctx_t *)ctx)->client, out);
}

static int
prov_paths(void *ctx, mqvpn_path_info_t *out, int max, int *n)
{
    return mgmt_prov_paths(((platform_ctx_t *)ctx)->client, out, max, n);
}

static int
prov_path_stats(void *ctx, mqvpn_client_path_stats_t *out, size_t stride, int max, int *n)
{
    return mgmt_prov_path_stats(((platform_ctx_t *)ctx)->client, out, stride, max, n);
}

static int
prov_reorder_stats(void *ctx, mgmt_reorder_stats_t *out)
{
    return mgmt_prov_reorder_stats(((platform_ctx_t *)ctx)->client, out);
}

/* "a.b.c.d:port" or "[v6]:port"; "" when the socket has no usable address. */
static void
fmt_local_address(int fd, char *buf, size_t len)
{
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    char host[INET6_ADDRSTRLEN];
    buf[0] = '\0';
    if (fd < 0 || getsockname(fd, (struct sockaddr *)&ss, &sl) != 0) return;
    if (!mqvpn_sa_ntop(&ss, host, sizeof(host))) return;
    if (ss.ss_family == AF_INET6)
        snprintf(buf, len, "[%s]:%u", host,
                 (unsigned)ntohs(((struct sockaddr_in6 *)&ss)->sin6_port));
    else
        snprintf(buf, len, "%s:%u", host,
                 (unsigned)ntohs(((struct sockaddr_in *)&ss)->sin_port));
}

static int
prov_snapshot(void *ctx, mgmt_snapshot_t *out)
{
    platform_ctx_t *p = ctx;
    uint64_t now_ms = mgmt_obs_now_ms();

    out->pid = (int64_t)getpid();
    mgmt_prov_fill_session(out, &p->obs, prov_cfg(p), mgmt_obs_mono_ms(), now_ms);
    /* not server_ip_str: only setup_routes() fills it, so it is empty with ManageRoutes
     * off */
    if (p->server_addrlen > 0)
        mqvpn_sa_ntop(&p->server_addr, out->server_resolved,
                      sizeof(out->server_resolved));

    snprintf(out->tun_name, sizeof(out->tun_name), "%s", p->tun.name);
    out->tun_up = p->tun_up;
    if (p->tun_up) {
        out->tun_mtu = p->tun.mtu;
        inet_ntop(AF_INET, &p->tun.addr, out->tun_ipv4, sizeof(out->tun_ipv4));
        if (p->tun.has_v6)
            inet_ntop(AF_INET6, &p->tun.addr6, out->tun_ipv6, sizeof(out->tun_ipv6));
    }
    mgmt_prov_set_flag(&out->routes_managed, p->manage_routes);
    mgmt_prov_set_flag(&out->routes_applied, p->routing_configured);
    mgmt_prov_set_flag(&out->dns_managed, p->dns.n_servers > 0);
    mgmt_prov_set_flag(&out->dns_applied, p->dns.active);
    mgmt_prov_set_flag(&out->killswitch_enabled, p->killswitch_enabled);
    mgmt_prov_set_flag(&out->killswitch_active, p->killswitch_active);

    for (int i = 0; i < p->n_paths && out->n_paths < MQVPN_MAX_PATHS; i++) {
        const platform_path_t *s = &p->paths[i];
        mgmt_path_snapshot_t *d;
        if (s->handle < 0) continue;
        d = &out->paths[out->n_paths++];
        d->handle = s->handle;
        snprintf(d->iface, sizeof(d->iface), "%s", s->iface);
        fmt_local_address(s->fd, d->local_address, sizeof(d->local_address));
    }
    return MGMT_PROV_OK;
}

void
mgmt_provider_posix_init(mgmt_provider_t *out, platform_ctx_t *p,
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
