// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * platform_linux.c — Linux platform layer for libmqvpn
 *
 * Bridges libmqvpn (sans-I/O) with Linux-specific I/O:
 *   - libevent event loop driving tick()
 *   - TUN device creation and I/O
 *   - UDP path sockets, one slot each (path_table.c)
 *   - Signal handling (posix/stop_signals.h)
 *
 * Routing and killswitch are in separate files (routing.c, killswitch.c).
 */

#include "platform_internal.h"
#include "platform_linux.h"
#include "control_socket.h"
#include "mgmt_runtime.h"
#include "session_ctl.h"
#include "mgmt_provider_common.h"
#include "log.h"
#include "compat/socket_compat.h"
#include "platform/path_line.h"
#include "mqvpn_internal.h" /* mqvpn_config_apply_reorder (INI reorder bridge) */
#include "netlink_mon.h"
#include "tun_offload.h"

#include <stdio.h>
#include <inttypes.h>

#define STATUS_INTERVAL_SEC 30
#define BULK_READ_COUNT     64
#define TUN_BUF_SIZE        65536
/* Teardown RX-offload telemetry line (client session stop and server cleanup).
 * ONE format definition, same drift hazard and consumers as
 * MQVPN_UDP_TX_LINE_FMT in mqvpn_internal.h. */
#define UDP_RX_LINE_FMT "udp-rx: receives=%" PRIu64 " datagrams=%" PRIu64 " gro_config=%d"
static void status_log_cb(evutil_socket_t fd, short what, void *arg);
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>

/* ================================================================
 *  Socket pinning to a specific egress interface
 * ================================================================ */

/* Pin an outgoing UDP socket to the given interface via SO_BINDTODEVICE.
 * Symmetric to win_pin_socket_to_iface() in platform_windows.c.
 * Returns 0 on success, -1 on failure. The caller decides whether
 * failure is fatal. */
int
linux_pin_socket_to_iface(int fd, const char *ifname)
{
    if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname,
                   (socklen_t)(strlen(ifname) + 1)) < 0) {
        LOG_WRN("setsockopt(SO_BINDTODEVICE, '%s'): %s", ifname, strerror(errno));
        return -1;
    }
    return 0;
}

/* ================================================================
 *  libmqvpn callbacks
 * ================================================================ */

/* Forward declarations for event handlers */
static void on_tun_read(evutil_socket_t fd, short what, void *arg);
void on_socket_read(evutil_socket_t fd, short what, void *arg);

static void
cb_tun_output(const uint8_t *pkt, size_t len, void *user_ctx)
{
    platform_ctx_t *p = (platform_ctx_t *)user_ctx;
    if (p->tun_up && p->tun.fd >= 0) mqvpn_tun_write(&p->tun, pkt, len);
}

static void
cb_tunnel_config_ready(const mqvpn_tunnel_info_t *info, void *user_ctx)
{
    platform_ctx_t *p = (platform_ctx_t *)user_ctx;
    mgmt_obs_on_tunnel_info(&p->obs, info);

    /* Clean up stale TUN event from previous connection (reconnect case) */
    if (p->ev_tun) {
        event_del(p->ev_tun);
        event_free(p->ev_tun);
        p->ev_tun = NULL;
    }
    if (p->tun.fd >= 0) {
        mqvpn_tun_destroy(&p->tun);
        p->tun.fd = -1;
        p->tun_up = 0;
    }

    /* Create TUN device — use tun_name_cfg which survives destroy/recreate */
    if (mqvpn_tun_create_opts(&p->tun, p->tun_name_cfg, p->tun_offload, p->tun_gro) < 0) {
        LOG_ERR("TUN create failed");
        goto fail;
    }

    /* Set IPv4 address */
    char local_ip[INET_ADDRSTRLEN];
    snprintf(local_ip, sizeof(local_ip), "%d.%d.%d.%d", info->assigned_ip[0],
             info->assigned_ip[1], info->assigned_ip[2], info->assigned_ip[3]);
    char peer_ip[INET_ADDRSTRLEN];
    snprintf(peer_ip, sizeof(peer_ip), "%d.%d.%d.%d", info->server_ip[0],
             info->server_ip[1], info->server_ip[2], info->server_ip[3]);

    if (mqvpn_tun_set_addr(&p->tun, local_ip, peer_ip, 32) < 0) goto fail;
    if (mqvpn_tun_set_mtu(&p->tun, info->mtu) < 0) goto fail;
    if (mqvpn_tun_up(&p->tun) < 0) goto fail;

    /* Set IPv6 address if available */
    if (info->has_v6) {
        p->has_v6 = 1;
        char v6str[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, info->assigned_ip6, v6str, sizeof(v6str));
        if (mqvpn_tun_set_addr6(&p->tun, v6str, info->assigned_prefix6) < 0)
            LOG_WRN("failed to set IPv6 address on TUN (continuing IPv4-only)");
    }

    LOG_INF("TUN %s configured: %s → %s (mtu=%d)", p->tun.name, local_ip, peer_ip,
            info->mtu);

    /* Set up routes, killswitch, DNS.
     *
     * manage_routes=false skips setup_routes() entirely. TUN is still
     * created + addressed + UP and the kernel auto-adds the connected
     * route for the tunnel subnet (e.g. 10.0.0.0/24 dev mqvpn0).
     *
     * Skipped: server-pin (<server_ip>/32 via orig gateway) + catch-all
     * redirect (0.0.0.0/1 + 128.0.0.0/1 + IPv6 ::/1 + 8000::/1 into
     * mqvpn0). Without these, traffic outside the tunnel subnet uses
     * the existing default route — the integrator must add `ip route`
     * / `ip rule` externally (router/embedded use case). killswitch
     * and DNS overrides remain independently controllable.
     */
    if (p->manage_routes) {
        if (setup_routes(p) < 0) {
            LOG_ERR("route setup failed, aborting tunnel");
            goto fail;
        }
    } else {
        LOG_INF("manage_routes=off: host routing table left untouched");
    }
    if (killswitch_allow_tun(p) < 0) {
        LOG_ERR("killswitch setup failed, aborting tunnel");
        goto fail;
    }
    if (p->dns.n_servers > 0) {
        if (mqvpn_dns_apply(&p->dns) < 0)
            LOG_WRN("DNS override failed (continuing without DNS override)");
    }

    /* Register TUN read event */
    p->ev_tun = event_new(p->eb, p->tun.fd, EV_READ | EV_PERSIST, on_tun_read, p);
    if (!p->ev_tun) {
        LOG_ERR("failed to create TUN event");
        goto fail;
    }
    event_add(p->ev_tun, NULL);
    p->tun_up = 1;

    /* Tell library the TUN is active */
    mqvpn_client_set_tun_active(p->client, 1, p->tun.fd);

    /* Start periodic status log */
    if (!p->ev_status) p->ev_status = evtimer_new(p->eb, status_log_cb, p);
    if (p->ev_status) {
        struct timeval tv = {.tv_sec = STATUS_INTERVAL_SEC};
        event_add(p->ev_status, &tv);
    }

    /* Start periodic dropped-path re-add timer. Carrier-up netlink events
     * fire only once and `netmon_try_readd_removed_path()` can fail synchronously
     * (e.g. re-adding is deferred while the interface has no route to the
     * server yet). Without this timer the slot
     * would sit in CLOSED_DROPPED indefinitely — no further netlink event
     * arrives because IP and link state never change again. The library's
     * tick_drive_retry_timer only services CREATE_WAIT/DEGRADED, not
     * CLOSED_DROPPED, so a platform-side timer is needed. */
    if (!p->ev_recover) p->ev_recover = evtimer_new(p->eb, recover_dropped_paths_cb, p);
    if (p->ev_recover) {
        struct timeval tv = {.tv_sec = RECOVER_INTERVAL_SEC};
        event_add(p->ev_recover, &tv);
    }

    return;

fail:
    killswitch_disallow_tun(p);
    if (p->manage_routes) cleanup_routes(p);
    mqvpn_dns_restore(&p->dns);
    if (p->tun.fd >= 0) mqvpn_tun_destroy(&p->tun);
    p->tun.fd = -1;
    p->tun_up = 0;
    /* Host state, not wire state — the TUN, its addressing, the routes, the
     * kill switch — so an in-process retry every ReconnectInterval seconds
     * would fail identically forever and tell nobody; Reconnect covers the
     * connection dropping, not a host the client cannot configure. Mark fatal
     * so the event loop exits non-zero once the disconnect below reaches
     * CLOSED, and leave it to the supervisor. Same as the Windows twin
     * (platform_windows.c cb_tunnel_config_ready, its rc in win_platform_run_client). */
    p->fatal_error = PLATFORM_FATAL_TUNNEL_SETUP;
    p->shutting_down = 1;
    /* Record it now: the disconnect reaches CLOSED at once, but tunnel_closed
     * fires only when the client is destroyed. */
    session_ctl_on_tunnel_closed(p->sctl, MQVPN_ERR_CLOSED, 1, NULL);
    mqvpn_client_disconnect(p->client);
}

/* The management event of a path, with its last_error. Callbacks may call it:
 * it reads the client only through a field getter. */
static void
record_path_event(platform_ctx_t *p, mqvpn_path_handle_t path, mqvpn_path_status_t status,
                  const char *iface)
{
    if (!p->obs.events) return;
    mgmt_path_error_t err;
    mgmt_prov_path_error(p->client, path, &err, NULL);
    mgmt_obs_on_path_event(&p->obs, path, status, iface, &err, mgmt_obs_now_ms());
}

static void
cb_tunnel_closed(mqvpn_error_t reason, void *user_ctx)
{
    platform_ctx_t *p = (platform_ctx_t *)user_ctx;
    if (session_ctl_on_tunnel_closed(p->sctl, reason,
                                     p->fatal_error == PLATFORM_FATAL_TUNNEL_SETUP,
                                     mgmt_prov_timeout_message(p->client))) {
        /* a failure: each path that got no answer or could not send says
         * so, in its current state (no state change reports it) */
        for (int i = 0; i < p->n_paths; i++) {
            mqvpn_path_fail_t fail;
            mqvpn_platform_reason_t why;
            mqvpn_path_status_t st;
            if (mqvpn_client_get_path_fail(p->client, p->paths[i].handle, &fail, &why,
                                           &st) == 0 &&
                (fail == MQVPN_PATH_FAIL_NO_ANSWER || fail == MQVPN_PATH_FAIL_SEND))
                record_path_event(p, p->paths[i].handle, st, p->paths[i].iface);
        }
    }
    LOG_INF("tunnel closed: %s", mqvpn_error_string(reason));
}

static void
cb_ready_for_tun(void *user_ctx)
{
    /* Backpressure cleared — TUN reading will resume on next tick */
    (void)user_ctx;
}

static void
cb_state_changed(mqvpn_client_state_t old_state, mqvpn_client_state_t new_state,
                 void *user_ctx)
{
    platform_ctx_t *p = (platform_ctx_t *)user_ctx;
    session_ctl_on_state(p->sctl, old_state, new_state);
    LOG_INF("state: %s → %s", mqvpn_client_state_string(old_state),
            mqvpn_client_state_string(new_state));

    /* On RECONNECTING or CLOSED, tear down TUN and platform resources so
     * that stale fd events don't fire ("tun read: Bad file descriptor").
     * The TUN will be recreated in cb_tunnel_config_ready on reconnect. */
    if (new_state == MQVPN_STATE_RECONNECTING || new_state == MQVPN_STATE_CLOSED) {
        /* PR5: path lifecycle state is owned by libmqvpn — no state mirror
         * to reset here. Library handles slot recycling across reconnects.
         * Each slot's recover_failures IS reset — Level-2 reconnect creates
         * a fresh xquic conn with fresh path_id namespace, so prior failures
         * shouldn't count against the new connection's retry budget. */
        for (int i = 0; i < p->n_paths; i++)
            p->paths[i].recover_failures = 0;
        if (p->ev_status) event_del(p->ev_status); /* pause — reused on reconnect */
        if (p->ev_recover) event_del(p->ev_recover);
        /* The kill switch itself stays: the tunnel is down from here on. */
        killswitch_disallow_tun(p);
        if (p->manage_routes) cleanup_routes(p);
        mqvpn_dns_restore(&p->dns);
        if (p->tun_up) {
            if (p->ev_tun) {
                event_del(p->ev_tun);
                event_free(p->ev_tun);
                p->ev_tun = NULL;
            }
            mqvpn_tun_destroy(&p->tun);
            p->tun.fd = -1;
            p->tun_up = 0;
            mqvpn_client_set_tun_active(p->client, 0, -1);
        }
        /* CLOSED we did not ask for: the connection ended and the library
         * will not retry it (reconnect off, or a rejected certificate), so
         * exit non-zero rather than idle on a dead client. */
        if (new_state == MQVPN_STATE_CLOSED && !p->shutting_down)
            p->fatal_error = PLATFORM_FATAL_CLOSED;
    }
}

static void
cb_path_event(mqvpn_path_handle_t path, mqvpn_path_status_t status, void *user_ctx)
{
    platform_ctx_t *p = (platform_ctx_t *)user_ctx;
    /* PR5: path lifecycle state is owned entirely by libmqvpn. Platform
     * no longer mirrors recoverable / removed state — netmon_try_reactivate_by_ifname
     * queries lib state directly via mqvpn_client_get_paths(). */
    const char *iface;
    PLATFORM_PATH_IFACE(iface, p, path);
    char line[PLATFORM_PATH_LINE_MAX];
    platform_fmt_path_line(line, sizeof(line), path, iface, status);
    LOG_INF("%s", line);
    record_path_event(p, path, status, iface);
}

static void
cb_mtu_updated(int mtu, void *user_ctx)
{
    platform_ctx_t *p = (platform_ctx_t *)user_ctx;
    if (p->tun_up) mqvpn_tun_set_mtu(&p->tun, mtu);
    LOG_INF("TUN MTU updated to %d", mtu);
}

static void
cb_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)user_ctx;
    switch (level) {
    case MQVPN_LOG_DEBUG: LOG_DBG("[lib] %s", msg); break;
    case MQVPN_LOG_INFO: LOG_INF("[lib] %s", msg); break;
    case MQVPN_LOG_WARN: LOG_WRN("[lib] %s", msg); break;
    case MQVPN_LOG_ERROR: LOG_ERR("[lib] %s", msg); break;
    }
}

static void
cb_reconnect_scheduled(int delay_sec, void *user_ctx)
{
    platform_ctx_t *p = (platform_ctx_t *)user_ctx;
    session_ctl_on_reconnect_scheduled(p->sctl, delay_sec);
    LOG_INF("reconnect scheduled in %d seconds", delay_sec);
}

static void
cb_redundant_copies(int paused, void *user_ctx)
{
    platform_ctx_t *p = (platform_ctx_t *)user_ctx;
    session_ctl_on_redundant(p->sctl, paused);
}

static void
status_log_cb(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    (void)what;
    platform_ctx_t *p = (platform_ctx_t *)arg;
    if (!p->client) return;

    mqvpn_client_state_t state = mqvpn_client_get_state(p->client);
    if (state != MQVPN_STATE_ESTABLISHED) return;

    mqvpn_stats_t stats;
    if (mqvpn_client_get_stats(p->client, &stats) != MQVPN_OK) return;

    mqvpn_path_info_t paths[MQVPN_MAX_PATHS];
    int n_paths = 0;
    mqvpn_client_get_paths(p->client, paths, MQVPN_MAX_PATHS, &n_paths);

    LOG_INF("[STATUS] state=established paths=%d tx=%" PRIu64 " rx=%" PRIu64
            " srtt=%dms dgram_lost=%" PRIu64 " lanes tcp/dgram/raw=%" PRIu64 "/%" PRIu64
            "/%" PRIu64 " tcp_dropped=%" PRIu64 " flows act/tot/rej=%" PRIu64 "/%" PRIu64
            "/%" PRIu64 " raw_markers=%" PRIu64,
            n_paths, stats.bytes_tx, stats.bytes_rx, stats.srtt_ms, stats.dgram_lost,
            stats.pkts_lane_tcp, stats.pkts_lane_dgram, stats.pkts_lane_raw,
            stats.pkts_lane_tcp_dropped, stats.tcp_flows_active, stats.tcp_flows_total,
            stats.tcp_flows_rejected, stats.raw_markers_active);

    for (int i = 0; i < n_paths; i++) {
        const char *st_str = mqvpn_path_status_string(paths[i].status);
        LOG_INF("[STATUS]   path%d=%s srtt=%dms tx=%" PRIu64 " rx=%" PRIu64 " %s", i,
                paths[i].name, paths[i].srtt_ms, paths[i].bytes_tx, paths[i].bytes_rx,
                st_str);
    }

    /* Re-arm timer */
    if (p->ev_status) {
        struct timeval tv = {.tv_sec = STATUS_INTERVAL_SEC};
        event_add(p->ev_status, &tv);
    }
}

/* ================================================================
 *  Event handlers
 * ================================================================ */

static void on_tick_timer(evutil_socket_t fd, short what, void *arg);

void
schedule_next_tick(platform_ctx_t *p)
{
    mqvpn_interest_t interest;
    mqvpn_client_get_interest(p->client, &interest);

    /* Every handler that can deliver packets to the TUN ends here. */
    if (p->tun_up && p->tun.fd >= 0) mqvpn_tun_flush(&p->tun);

    int ms = interest.next_timer_ms;
    struct timeval tv = {
        .tv_sec = ms / 1000,
        .tv_usec = (ms % 1000) * 1000,
    };
    event_add(p->ev_tick, &tv);

    /* Enable/disable TUN read based on interest */
    if (p->tun_up && p->tun.fd >= 0) {
        if (interest.tun_readable && !event_pending(p->ev_tun, EV_READ, NULL))
            event_add(p->ev_tun, NULL);
        else if (!interest.tun_readable && event_pending(p->ev_tun, EV_READ, NULL))
            event_del(p->ev_tun);
        /* Segments kept from before a backpressure stop are no longer in the
         * fd, so it may never become readable for them: run the read handler. */
        if (interest.tun_readable && mqvpn_tun_has_pending(&p->tun))
            event_active(p->ev_tun, EV_READ, 1);
    }
}

static void
on_tick_timer(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    (void)what;
    platform_ctx_t *p = (platform_ctx_t *)arg;

    mqvpn_client_tick(p->client);
    schedule_next_tick(p);
}

static void
on_tun_read(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    (void)what;
    platform_ctx_t *p = (platform_ctx_t *)arg;
    uint8_t buf[TUN_BUF_SIZE];

    /* Finish the segments of a super-packet already split off the kernel
     * read, even past the budget: they are not in the fd any more. */
    for (int i = 0; i < BULK_READ_COUNT || mqvpn_tun_has_pending(&p->tun); i++) {
        int n = mqvpn_tun_read(&p->tun, buf, sizeof(buf));
        if (n <= 0) break;

        int ret = mqvpn_client_on_tun_packet(p->client, buf, (size_t)n);
        if (ret == MQVPN_ERR_AGAIN) {
            /* Backpressure — stop reading TUN until ready_for_tun callback */
            event_del(p->ev_tun);
            break;
        }
    }

    /* The sends above updated the engine's requested wake (pacing flush,
     * PTO) — drive the engine and re-arm the tick from it, exactly as
     * on_socket_read does. Without this, outbound-only traffic leaves the
     * old timer armed: if the sent packet is lost, no ACK arrives to
     * re-arm, and the PTO probe waits on the stale (possibly seconds-out)
     * timer. */
    mqvpn_client_tick(p->client);
    schedule_next_tick(p);
}

void
on_socket_read(evutil_socket_t fd, short what, void *arg)
{
    (void)what;
    /* The event's arg is its slot (platform_path_arm), so no fd -> slot
     * scan: nothing on the receive path mutates the table — the netlink
     * re-add runs from its own libevent event, never reentrantly here. */
    platform_path_t *s = (platform_path_t *)arg;
    platform_ctx_t *p = s->p;

    if (!s->bind_ctx) {
        /* Unreachable by construction: a read event is armed only after
         * add_path succeeded (startup loop, netmon re-add), and
         * platform_path_close_socket frees it before the transport is
         * released. Kept anyway: were an invariant ever broken, a
         * level-triggered event on a socket nobody drains would spin at
         * 100 % CPU — disarming it turns that into this one WARN. */
        LOG_WRN("path rx: no transport for fd=%d, disarming its event", (int)fd);
        platform_path_disarm(s);
        return;
    }
    /* Budget, truncation, GRO split and counters all live in the bind now
     * (shared with the server's read path). A hard error is ignored here,
     * as before: netlink owns drop detection. */
    (void)mqvpn_bind_posix_path_drain(s->bind_ctx, p->client, s->handle, BULK_READ_COUNT);

    /* Drive engine after receiving packets */
    mqvpn_client_tick(p->client);
    schedule_next_tick(p);
}

static void
on_signal(evutil_socket_t sig, short what, void *arg)
{
    (void)sig;
    (void)what;
    platform_ctx_t *p = (platform_ctx_t *)arg;

    LOG_INF("received signal, shutting down...");
    /* Breaks the loop itself, with or without a client: a client already in
     * CLOSED or IDLE delivers no transition to do it. */
    session_ctl_request_exit(p->sctl);
}


/* ================================================================
 *  Main entry point: linux_platform_run_client
 * ================================================================ */

/* The tunnel-independent part of ctx: zeroed, with no fd open. eb, obs and sctl are
 * kept. */
static void
client_ctx_reset(platform_ctx_t *ctx)
{
    struct event_base *eb = ctx->eb;
    mgmt_obs_t obs = ctx->obs;
    session_ctl_t *sctl = ctx->sctl;
    memset(ctx, 0, sizeof(*ctx));
    ctx->eb = eb;
    ctx->obs = obs;
    ctx->sctl = sctl;
    ctx->tun.fd = -1;
    ctx->nl_fd = -1;
}

/* Undoes the DNS override an earlier run died with (see mqvpn_dns_restore_stale). */
static void
restore_stale_dns(const char *tun_name)
{
    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);
    snprintf(dns.tun_name, sizeof(dns.tun_name), "%s", tun_name);
    mqvpn_dns_restore_stale(&dns);
}

/* One tunnel, from cfg to the first tick: everything that lives only while
 * the client is connected or reconnecting. ctx is as client_ctx_reset left
 * it, with an event base. Does not drive the engine. On a failure the caller
 * runs client_session_stop if ctx->client is set and client_ctx_reset if not: the
 * failures before the client exists leave nothing open, but they do leave fields set. */
static session_start_result_t
client_session_start(platform_ctx_t *ctx, const mqvpn_client_cfg_t *cfg)
{
    ctx->server_port = cfg->server_port;
    ctx->killswitch_enabled = cfg->kill_switch;
    ctx->manage_routes = cfg->manage_routes;
    ctx->pmtud = cfg->pmtud;
    ctx->udp_gro = cfg->udp_gro;
    ctx->udp_gso = cfg->udp_gso;
    ctx->tun_offload = cfg->tun_offload;
    ctx->tun_gro = cfg->tun_gro;

    /* Pre-set TUN name (save to tun_name_cfg too — survives TUN destroy/recreate) */
    if (cfg->tun_name) {
        snprintf(ctx->tun.name, sizeof(ctx->tun.name), "%s", cfg->tun_name);
        snprintf(ctx->tun_name_cfg, sizeof(ctx->tun_name_cfg), "%s", cfg->tun_name);
    } else {
        snprintf(ctx->tun_name_cfg, sizeof(ctx->tun_name_cfg), "mqvpn0");
    }

    /* DNS setup */
    mqvpn_dns_init(&ctx->dns);
    snprintf(ctx->dns.tun_name, sizeof(ctx->dns.tun_name), "%s", ctx->tun_name_cfg);
    for (int i = 0; i < cfg->n_dns; i++)
        mqvpn_dns_add_server(&ctx->dns, cfg->dns_servers[i]);
    /* Even with no DNS configured now: an earlier run may have had one. */
    restore_stale_dns(ctx->tun_name_cfg);
    killswitch_remove_stale();

    /* Resolve server address */
    if (mqvpn_resolve_host(cfg->server_addr, &ctx->server_addr, &ctx->server_addrlen) <
        0) {
        LOG_ERR("could not resolve server address: %s", cfg->server_addr);
        return SESSION_START_E_RESOLVE;
    }
    mqvpn_sa_set_port(&ctx->server_addr, (uint16_t)cfg->server_port);

    /* Create libmqvpn config */
    mqvpn_config_t *lib_cfg = mqvpn_config_new();
    if (!lib_cfg) {
        LOG_ERR("failed to allocate config");
        return SESSION_START_E_SETUP;
    }

    if (mqvpn_platform_apply_client_config(lib_cfg, cfg) != MQVPN_OK) {
        /* the bridge has said which setting the library refused */
        mqvpn_config_free(lib_cfg);
        return SESSION_START_E_SETUP;
    }
    /* Linux-only knob, deliberately outside the shared bridge (vpn_client.h).
     * Unconditional: 0 is a meaningful explicit-disable, not "unset". */
    mqvpn_config_set_udp_gso(lib_cfg, cfg->udp_gso);

    /* Create callbacks */
    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = cb_tun_output;
    cbs.tunnel_config_ready = cb_tunnel_config_ready;
    cbs.tunnel_closed = cb_tunnel_closed;
    cbs.ready_for_tun = cb_ready_for_tun;
    cbs.state_changed = cb_state_changed;
    cbs.path_event = cb_path_event;
    cbs.mtu_updated = cb_mtu_updated;
    cbs.log = cb_log;
    cbs.reconnect_scheduled = cb_reconnect_scheduled;
    cbs.redundant_copies = cb_redundant_copies;

    /* Create client */
    ctx->client = mqvpn_client_new(lib_cfg, &cbs, ctx);
    mqvpn_config_free(lib_cfg);
    if (!ctx->client) {
        LOG_ERR("failed to create mqvpn client");
        return SESSION_START_E_SETUP;
    }

    /* Set server address on client */
    mqvpn_client_set_server_addr(ctx->client, (struct sockaddr *)&ctx->server_addr,
                                 ctx->server_addrlen);

    /* Create UDP sockets: one slot per configured interface, or one "any" slot */
    if (platform_paths_open(ctx, cfg->n_paths, cfg->path_ifaces, cfg->path_backup) < 0)
        return SESSION_START_E_SETUP;

    /* Register paths with library and create socket events */
    for (int i = 0; i < ctx->n_paths; i++) {
        platform_path_t *s = &ctx->paths[i];

        if (s->iface[0]) {
            if (linux_pin_socket_to_iface(s->fd, s->iface) < 0) {
                LOG_ERR("path[%d] iface pin failed for '%s'; --path values must "
                        "be valid interface names (see `ip link`)",
                        i, s->iface);
                return SESSION_START_E_SETUP;
            }
        }

        /* Transport ctx borrows the fd. Buffers (7 MiB, as before) and GRO
         * are its job; "udp-gro: " is logged HERE (site-specific wording the
         * e2e config test asserts, Arm C requires absence when UdpGro=false). */
        mqvpn_bind_posix_opts_t bopts = {0};
        bopts.struct_size = sizeof(bopts);
        bopts.udp_gso = cfg->udp_gso;
        bopts.udp_gro = ctx->udp_gro;
        bopts.socket_buf_bytes = 0;
        snprintf(bopts.tag, sizeof(bopts.tag), "%s", s->iface[0] ? s->iface : "path");
        void *tctx = NULL;
        if (mqvpn_bind_posix_path_new(s->fd, &bopts, &tctx) != MQVPN_OK) {
            LOG_ERR("path[%d] transport setup failed", i);
            return SESSION_START_E_SETUP;
        }
        if (ctx->udp_gro) {
            if (mqvpn_bind_posix_path_gro_enabled(tctx)) {
                LOG_INF("udp-gro: enabled on path[%d]", i);
            } else {
                LOG_INF("udp-gro: unavailable on path[%d] (%s); receiving one "
                        "datagram per syscall",
                        i, strerror(mqvpn_bind_posix_path_gro_errno(tctx)));
            }
        }

        mqvpn_path_desc_t desc;
        platform_path_fill_desc(ctx, s, &desc);
        ctx->adding_iface = s->iface;
        s->handle = mqvpn_client_add_path(ctx->client, &desc, mqvpn_bind_posix_path_ops(),
                                          tctx, NULL);
        ctx->adding_iface = NULL;
        if (s->handle < 0) {
            LOG_ERR("failed to register path %d with library", i);
            mqvpn_bind_posix_path_free(tctx); /* add failed: still ours */
            return SESSION_START_E_SETUP;
        }
        s->bind_ctx = tctx; /* library-owned from here */

        if (platform_path_arm(s) < 0) {
            LOG_ERR("path[%d] read event setup failed on %s", i,
                    s->iface[0] ? s->iface : "(any)");
            return SESSION_START_E_SETUP;
        }
    }

    /* Netlink path recovery accelerator (non-fatal if fails) */
    setup_netlink(ctx);

    /* Tick timer */
    ctx->ev_tick = event_new(ctx->eb, -1, 0, on_tick_timer, ctx);

    /* Up before the first packet to the server and until the process exits:
     * connecting and reconnecting are when traffic would otherwise leave in
     * the clear. */
    if (setup_killswitch(ctx) < 0) {
        LOG_ERR("killswitch setup failed, aborting");
        return SESSION_START_E_SETUP;
    }

    /* Connect */
    if (mqvpn_client_connect(ctx->client) != MQVPN_OK) {
        LOG_ERR("client connect failed");
        return SESSION_START_E_SETUP;
    }

    /* Schedule initial tick */
    schedule_next_tick(ctx);

    return SESSION_START_OK;
}

/* What client_session_stop could not put back, which it leaves set in ctx: kill
 * switch rules still in place, or a resolv.conf still holding the tunnel's DNS. */
static int
session_cleanup_failed(const platform_ctx_t *ctx)
{
    return ctx->killswitch_active || ctx->dns.restore_failed;
}

/* Ends the tunnel client_session_start began (or began and failed after the
 * client was created). Returns 0 with ctx ready for another start. Returns
 * -1, with ctx not reset, when the host could not be put back: kill switch
 * rules that are still in place, or a resolv.conf that still holds the
 * tunnel's DNS servers. */
static int
client_session_stop(platform_ctx_t *ctx)
{
    /* Whole-client teardown contract:
     *   1. RX is quiesced: this never runs inside a client or read callback
     *      (after the loop, or from the session controller's flush), and the
     *      events are freed below.
     *   2. Harvest every still-attached transport's RX counters NOW — the
     *      ctxs are finalised inside client_destroy and dangle afterwards.
     *   3. client_destroy: final flush (sends on the still-open fds), engine
     *      teardown, ctx finalisation. Never call on_platform_path_released
     *      after this.
     *   4. Emit the udp-rx line, then close the fds (platform_paths_close_all).
     *      Step 2 already took the numbers off the ctxs, so these last two
     *      are order-independent — the server does them the other way
     *      round, and both lines report the same totals either way. */
    for (int i = 0; i < ctx->n_paths; i++) {
        uint64_t r, d;
        platform_read_rx_stats(&ctx->paths[i], &r, &d);
        ctx->gro_receives += r;
        ctx->gro_datagrams += d;
    }

    /* Library teardown FIRST, while every callback-owned platform object is
     * still alive (see the pre-refactor comment history: the destroy-time
     * flush drives the engine and can fire cb_state_changed). Path fds must
     * outlive the destroy (the flush sends on them). */
    if (ctx->client) mqvpn_client_destroy(ctx->client);
    ctx->client = NULL;
    for (int i = 0; i < ctx->n_paths; i++)
        ctx->paths[i].bind_ctx = NULL; /* finalised by destroy */

    /* Clean up platform resources */
    cleanup_killswitch(ctx);
    if (ctx->manage_routes) cleanup_routes(ctx);
    mqvpn_dns_restore(&ctx->dns);

    if (ctx->tun_up) {
        if (ctx->ev_tun) {
            event_del(ctx->ev_tun);
            event_free(ctx->ev_tun);
        }
        mqvpn_tun_destroy(&ctx->tun);
    }

    if (ctx->ev_netlink) {
        event_del(ctx->ev_netlink);
        event_free(ctx->ev_netlink);
    }
    if (ctx->nl_fd >= 0) close(ctx->nl_fd);

    if (ctx->ev_tick) {
        event_del(ctx->ev_tick);
        event_free(ctx->ev_tick);
    }
    if (ctx->ev_status) {
        event_del(ctx->ev_status);
        event_free(ctx->ev_status);
    }
    if (ctx->ev_recover) {
        event_del(ctx->ev_recover);
        event_free(ctx->ev_recover);
    }

    /* Receive-side offload summary (counters documented in platform_ctx_t).
     * Emitted on every teardown path — including gro_config=0 — so the bench
     * and e2e can parse one stable line per run regardless of configuration.
     * (The failures before the client exists — host resolve, config alloc,
     * client create — never get here and emit nothing; every later failure
     * does and emits zeros. Either way the run carried no
     * traffic, so a consumer must treat a missing line and a zero line the
     * same.) Deliberately NOT prefixed "udp-gro: ": that prefix is an
     * enablement marker whose absence is asserted when UdpGro=false. */
    LOG_INF(UDP_RX_LINE_FMT, ctx->gro_receives, ctx->gro_datagrams, ctx->udp_gro);

    /* Path fds (and their read events) close only here, after the library
     * is gone (see the destroy comment above): the
     * destroy-time flush sends on them, and the library never closes them
     * itself. */
    platform_paths_close_all(ctx);

    if (session_cleanup_failed(ctx)) return -1;
    client_ctx_reset(ctx);
    return 0;
}

/* The session controller's view of this platform (session_ctl_ops_t). */
static session_start_result_t
op_start(void *pctx, const mqvpn_client_cfg_t *cfg)
{
    return client_session_start(pctx, cfg);
}

static int
op_stop(void *pctx)
{
    platform_ctx_t *ctx = pctx;
    if (ctx->client) return client_session_stop(ctx);
    client_ctx_reset(ctx); /* a start that failed before the client: nothing open */
    return 0;
}

static void
op_request_close(void *pctx)
{
    platform_ctx_t *ctx = pctx;
    if (!ctx->client) return;
    ctx->shutting_down = 1;
    mqvpn_client_disconnect(ctx->client);
}

static int
op_has_session(void *pctx)
{
    return ((platform_ctx_t *)pctx)->client != NULL;
}

static const session_ctl_ops_t k_session_ops = {op_start, op_stop, op_request_close,
                                                op_has_session};

int
linux_platform_run_client(const mqvpn_client_cfg_t *cfg,
                          const mqvpn_client_cfg_source_t *src)
{
    mqvpn_ignore_sigpipe();

    int rc = 1;
    int persistent = cfg->client_mgmt_persistent;
    mgmt_runtime_t mgmt = {0};
    mgmt_provider_t prov;
    mqvpn_stop_signals_t stop_signals = {0}; /* the process's, across sessions */
    platform_ctx_t ctx = {0};
    client_ctx_reset(&ctx);

    ctx.eb = event_base_new();
    if (!ctx.eb) {
        LOG_ERR("event_base_new failed");
        return 1;
    }

    /* Management endpoint (off unless [ClientManagement] Enabled). The session
     * start can block (name resolution) and nothing serves requests until the
     * loop runs, so it opens only once the loop is about to run. A failure is
     * logged; the default mode carries on without it, the persistent mode
     * (nothing to run without it) exits 1. */
    ctx.obs.started_mono_ms = mgmt_obs_mono_ms();
    ctx.obs.events = mgmt_runtime_init(&mgmt, cfg, mgmt_obs_now_ms());
    mgmt_provider_posix_init(&prov, &ctx);
    ctx.sctl =
        session_ctl_new(ctx.eb, &k_session_ops, &ctx, &ctx.obs, cfg, src, persistent);
    if (!ctx.sctl) {
        LOG_ERR("out of memory");
        mgmt_runtime_stop(&mgmt);
        event_base_free(ctx.eb);
        return 1;
    }
    mgmt_runtime_opts_t mgmt_opts = {
        .cfg = cfg, .provider = &prov, .control = session_ctl_control(ctx.sctl)};
    mqvpn_stop_signals_add(&stop_signals, ctx.eb, on_signal, &ctx);

    /* A persistent client may idle without a session: put back now what an
     * earlier run left, not at the first connect. */
    if (persistent) {
        restore_stale_dns(cfg->tun_name ? cfg->tun_name : "mqvpn0");
        killswitch_remove_stale();
    }

    /* The startup session starts here, before the loop, as it always has. */
    if (cfg->server_addr[0]) {
        session_ctl_connect_startup(ctx.sctl);
        session_ctl_flush(ctx.sctl);
    }

    /* An exit requested before the loop runs (a failed start) would be lost
     * by event_base_dispatch, which clears a pending loopbreak. */
    if (!session_ctl_exit_requested(ctx.sctl)) {
        if (mgmt_runtime_start(&mgmt, ctx.eb, &mgmt_opts) < 0 && persistent) {
            LOG_ERR("persistent mode needs the management endpoint");
            session_ctl_request_exit(ctx.sctl);
        } else {
            LOG_INF("entering event loop...");
            event_base_dispatch(ctx.eb);
            /* persistent: a session that failed is not the process failing */
            rc = persistent ? ctx.fatal_error == PLATFORM_FATAL_PATH_RELEASE
                            : ctx.fatal_error != 0;
            if (ctx.fatal_error == PLATFORM_FATAL_PATH_RELEASE)
                LOG_ERR("exiting: path release refused by the library");
            else if (!persistent && ctx.fatal_error == PLATFORM_FATAL_CLOSED)
                LOG_ERR("exiting: connection closed");
            else if (rc)
                LOG_ERR("exiting: tunnel setup failed");
        }
    }
    mgmt_runtime_stop(&mgmt); /* before the client goes: the provider reads it */
    ctx.obs.events = NULL;    /* freed by mgmt_runtime_stop() */
    session_ctl_shutdown(ctx.sctl);
    if (session_cleanup_failed(&ctx)) {
        LOG_ERR("exiting: cleanup failed, see the errors above");
        rc = 1;
    }
    if (session_ctl_exit_code(ctx.sctl)) rc = 1;

    session_ctl_free(ctx.sctl);
    mqvpn_stop_signals_free(&stop_signals);
    event_base_free(ctx.eb);
    return rc;
}

/* ================================================================
 *  Server platform layer
 * ================================================================ */

/* Registry entry tracking readiness interest for one egress TCP fd that
 * the core (src/hybrid/tcp_egress.c) opened and manages itself — the
 * platform only maps the fd to the libevent event multiplexing it.
 * libevent events aren't individually mutable, so a want_read/want_write
 * change means tearing down and recreating the event (see
 * platform_egress_fd_register()). */
typedef struct {
    int fd; /* -1 = empty slot */
    struct event *ev;
    void *fd_ctx;
    struct server_platform_ctx_s *sp; /* backpointer for the event callback */
} egress_fd_slot_t;

typedef struct server_platform_ctx_s {
    mqvpn_server_t *server;
    struct event_base *eb;
    struct event *ev_tick;
    struct event *ev_tun;
    struct event *ev_socket;
    mqvpn_stop_signals_t stop_signals;
    mqvpn_tun_t tun;
    int tun_up;
    int tun_offload; /* [Advanced] TunOffload */
    int tun_gro;     /* [Advanced] TunGro */
    int udp_fd;
    /* mqvpn_bind_posix server transport over udp_fd; owned by the library
     * after set_transport (finalised inside mqvpn_server_destroy). */
    void *bind_ctx;
    int shutting_down;
    ctrl_socket_t *ctrl;

    /* Receive-side offload telemetry — same meaning as platform_ctx_t's pair.
     * Accumulators only: the bind counts inside the transport ctx, so these
     * hold what has already been harvested (at teardown) and svr_rx_stats
     * adds the live ctx numbers on top when the control API asks. No udp_gro
     * flag here: the listen socket is created exactly once, so teardown reads
     * cfg->udp_gro. */
    uint64_t gro_receives;  /* recvmsg calls whose data was delivered —
                             * same exclusions as platform_ctx_t's pair */
    uint64_t gro_datagrams; /* datagrams delivered to the library */

    /* Egress fd registry (hybrid TCP lane, D1). Sized once at server start
     * from mqvpn_server_egress_fd_budget() so the platform's registry and
     * the core's own fd cap can never drift apart. */
    egress_fd_slot_t *egress_fds;
    int n_egress_fds;
} server_platform_ctx_t;

static void svr_on_tick(evutil_socket_t fd, short what, void *arg);
static void svr_on_tun_read(evutil_socket_t fd, short what, void *arg);

static void
svr_schedule_next_tick(server_platform_ctx_t *sp)
{
    mqvpn_interest_t interest;
    mqvpn_server_get_interest(sp->server, &interest);

    if (sp->tun_up && sp->tun.fd >= 0) mqvpn_tun_flush(&sp->tun);

    int ms = interest.next_timer_ms;
    struct timeval tv = {
        .tv_sec = ms / 1000,
        .tv_usec = (ms % 1000) * 1000,
    };
    event_add(sp->ev_tick, &tv);

    /* Enable/disable TUN read based on interest */
    if (sp->tun_up && sp->tun.fd >= 0 && sp->ev_tun) {
        if (interest.tun_readable && !event_pending(sp->ev_tun, EV_READ, NULL))
            event_add(sp->ev_tun, NULL);
        else if (!interest.tun_readable && event_pending(sp->ev_tun, EV_READ, NULL))
            event_del(sp->ev_tun);
        if (interest.tun_readable && mqvpn_tun_has_pending(&sp->tun))
            event_active(sp->ev_tun, EV_READ, 1);
    }
}

static void
svr_on_tick(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    (void)what;
    server_platform_ctx_t *sp = (server_platform_ctx_t *)arg;
    mqvpn_server_tick(sp->server);
    svr_schedule_next_tick(sp);
}

static void
svr_cb_tun_output(const uint8_t *pkt, size_t len, void *user_ctx)
{
    server_platform_ctx_t *sp = (server_platform_ctx_t *)user_ctx;
    if (sp->tun_up && sp->tun.fd >= 0) mqvpn_tun_write(&sp->tun, pkt, len);
}

static void
svr_cb_tunnel_config_ready(const mqvpn_tunnel_info_t *info, void *user_ctx)
{
    server_platform_ctx_t *sp = (server_platform_ctx_t *)user_ctx;

    /* Create TUN device */
    const char *tun_name = sp->tun.name[0] ? sp->tun.name : "mqvpn0";
    if (mqvpn_tun_create_opts(&sp->tun, tun_name, sp->tun_offload, sp->tun_gro) < 0) {
        LOG_ERR("TUN create failed");
        return;
    }

    /* Set IPv4 address — server gets assigned_ip (the .1 address) */
    char srv_ip[INET_ADDRSTRLEN], base_ip[INET_ADDRSTRLEN];
    snprintf(srv_ip, sizeof(srv_ip), "%d.%d.%d.%d", info->assigned_ip[0],
             info->assigned_ip[1], info->assigned_ip[2], info->assigned_ip[3]);
    snprintf(base_ip, sizeof(base_ip), "%d.%d.%d.%d", info->server_ip[0],
             info->server_ip[1], info->server_ip[2], info->server_ip[3]);

    if (mqvpn_tun_set_addr(&sp->tun, srv_ip, base_ip, info->assigned_prefix) < 0) return;
    if (mqvpn_tun_set_mtu(&sp->tun, info->mtu) < 0) return;
    if (mqvpn_tun_up(&sp->tun) < 0) return;

    /* IPv6 if available */
    if (info->has_v6) {
        char v6str[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, info->assigned_ip6, v6str, sizeof(v6str));
        if (mqvpn_tun_set_addr6(&sp->tun, v6str, info->assigned_prefix6) < 0)
            LOG_WRN("failed to set IPv6 on TUN (continuing IPv4-only)");
    }

    LOG_INF("TUN %s configured: %s (mtu=%d)", sp->tun.name, srv_ip, info->mtu);

    /* Register TUN read event */
    sp->ev_tun = event_new(sp->eb, sp->tun.fd, EV_READ | EV_PERSIST, svr_on_tun_read, sp);
    if (sp->ev_tun) {
        event_add(sp->ev_tun, NULL);
        sp->tun_up = 1;
    }
}

static void
svr_cb_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)user_ctx;
    switch (level) {
    case MQVPN_LOG_DEBUG: LOG_DBG("[svr] %s", msg); break;
    case MQVPN_LOG_INFO: LOG_INF("[svr] %s", msg); break;
    case MQVPN_LOG_WARN: LOG_WRN("[svr] %s", msg); break;
    case MQVPN_LOG_ERROR: LOG_ERR("[svr] %s", msg); break;
    }
}

static void
svr_on_tun_read(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    (void)what;
    server_platform_ctx_t *sp = (server_platform_ctx_t *)arg;
    uint8_t buf[TUN_BUF_SIZE];

    for (int i = 0; i < BULK_READ_COUNT || mqvpn_tun_has_pending(&sp->tun); i++) {
        int n = mqvpn_tun_read(&sp->tun, buf, sizeof(buf));
        if (n <= 0) break;

        int ret = mqvpn_server_on_tun_packet(sp->server, buf, (size_t)n);
        if (ret == MQVPN_ERR_AGAIN) {
            /* Backpressure — stop reading TUN */
            event_del(sp->ev_tun);
            break;
        }
    }
    mqvpn_server_tick(sp->server);
    svr_schedule_next_tick(sp);
}

static void
svr_on_socket_read(evutil_socket_t fd, short what, void *arg)
{
    (void)fd; /* the transport ctx owns the fd */
    (void)what;
    server_platform_ctx_t *sp = (server_platform_ctx_t *)arg;

    /* Semantics (budget, truncation, GRO split, counters) live in the bind —
     * shared with the client's on_socket_read. A hard error is ignored here,
     * as before. */
    (void)mqvpn_bind_posix_server_drain(sp->bind_ctx, sp->server, BULK_READ_COUNT);

    mqvpn_server_tick(sp->server);
    svr_schedule_next_tick(sp);
}

/* ─── Egress fd registry (hybrid TCP lane, D1) ───
 *
 * The core (src/hybrid/tcp_egress.c) owns every egress fd's socket()/
 * connect()/send()/recv()/close() syscalls directly; these callbacks only
 * (un)register the platform's interest in an already-open fd. Linear scan
 * is fine — register/unregister fire on state-change, not per-packet. */

static egress_fd_slot_t *
find_egress_slot(server_platform_ctx_t *sp, int fd)
{
    for (int i = 0; i < sp->n_egress_fds; i++) {
        if (sp->egress_fds[i].fd == fd) return &sp->egress_fds[i];
    }
    return NULL;
}

static egress_fd_slot_t *
find_or_alloc_egress_slot(server_platform_ctx_t *sp, int fd)
{
    egress_fd_slot_t *existing = find_egress_slot(sp, fd);
    if (existing) return existing;

    for (int i = 0; i < sp->n_egress_fds; i++) {
        if (sp->egress_fds[i].fd == -1) return &sp->egress_fds[i];
    }
    return NULL;
}

static void
on_egress_fd_event(evutil_socket_t fd, short what, void *arg)
{
    egress_fd_slot_t *slot = (egress_fd_slot_t *)arg;
    server_platform_ctx_t *sp = slot->sp;
    mqvpn_server_on_egress_fd_ready(sp->server, (int)fd, slot->fd_ctx,
                                    (what & EV_READ) != 0, (what & EV_WRITE) != 0);
    mqvpn_server_tick(sp->server);
    svr_schedule_next_tick(sp);
}

static void
platform_egress_fd_register(int fd, int want_read, int want_write, void *fd_ctx,
                            void *user_ctx)
{
    server_platform_ctx_t *sp = (server_platform_ctx_t *)user_ctx;
    egress_fd_slot_t *slot = find_or_alloc_egress_slot(sp, fd);
    if (!slot) {
        LOG_WRN("egress fd registry full, fd=%d not polled", fd);
        return;
    }

    /* Re-register: tear down the old event with stale want_read/want_write
     * flags first — libevent events aren't individually mutable. */
    if (slot->ev) {
        event_del(slot->ev);
        event_free(slot->ev);
        slot->ev = NULL;
    }

    short flags = EV_PERSIST | (want_read ? EV_READ : 0) | (want_write ? EV_WRITE : 0);
    slot->fd = fd;
    slot->fd_ctx = fd_ctx;
    slot->sp = sp;
    slot->ev = event_new(sp->eb, fd, flags, on_egress_fd_event, slot);
    if (!slot->ev) {
        LOG_WRN("event_new failed for egress fd=%d", fd);
        slot->fd = -1;
        slot->fd_ctx = NULL;
        return;
    }
    if (event_add(slot->ev, NULL) < 0) {
        LOG_WRN("event_add failed for egress fd=%d", fd);
        event_free(slot->ev);
        slot->ev = NULL;
        slot->fd = -1;
        slot->fd_ctx = NULL;
    }
}

static void
platform_egress_fd_unregister(int fd, void *user_ctx)
{
    server_platform_ctx_t *sp = (server_platform_ctx_t *)user_ctx;
    egress_fd_slot_t *slot = find_egress_slot(sp, fd);
    if (!slot) return;

    /* Load-bearing libevent guarantee: event_del also removes a pending
     * activation already queued in the current loop pass, so once this
     * returns, on_egress_fd_event can never fire for this (possibly
     * already-destroyed) flow again. */
    if (slot->ev) {
        event_del(slot->ev);
        event_free(slot->ev);
    }
    slot->ev = NULL;
    slot->fd = -1;
    slot->fd_ctx = NULL;
}

/* mqvpn_server_callbacks_t.egress_dst_is_local: one RTM_GETROUTE
 * (route_check.c), answered inside the send() call, so the event loop never
 * waits on it. It runs once per connect-tcp request, which is about to
 * create a socket and connect() anyway. */
static int
platform_egress_dst_is_local(const struct sockaddr *dst, socklen_t dst_len,
                             void *user_ctx)
{
    (void)user_ctx;
    struct sockaddr_storage ss;
    if (dst_len > sizeof(ss)) return -1;
    memset(&ss, 0, sizeof(ss));
    memcpy(&ss, dst, dst_len);
    return route_dst_is_local(&ss);
}

static void
svr_on_signal(evutil_socket_t sig, short what, void *arg)
{
    (void)sig;
    (void)what;
    server_platform_ctx_t *sp = (server_platform_ctx_t *)arg;
    LOG_INF("received signal, shutting down server...");
    sp->shutting_down = 1;
    event_base_loopbreak(sp->eb);
}

static int
svr_create_udp_socket(const char *addr, int port, struct sockaddr_storage *out_addr,
                      socklen_t *out_addrlen)
{
    sa_family_t af = AF_INET;
    struct in_addr addr4;
    struct in6_addr addr6;
    if (addr && addr[0]) {
        if (inet_pton(AF_INET6, addr, &addr6) == 1)
            af = AF_INET6;
        else if (inet_pton(AF_INET, addr, &addr4) == 1)
            af = AF_INET;
        else {
            LOG_ERR("invalid listen address: %s", addr);
            return -1;
        }
    }

    int fd = socket(af, SOCK_DGRAM, 0);
    if (fd < 0) {
        LOG_ERR("socket: %s", strerror(errno));
        return -1;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        LOG_ERR("fcntl: %s", strerror(errno));
        close(fd);
        return -1;
    }

    int optval = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval));
    /* Socket buffers are sized by the transport ctx (bind default), as on
     * the client paths. */

    memset(out_addr, 0, sizeof(*out_addr));
    if (af == AF_INET6) {
        int v6only = 1;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)out_addr;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons((uint16_t)port);
        if (addr && addr[0])
            sin6->sin6_addr = addr6;
        else
            sin6->sin6_addr = in6addr_any;
        *out_addrlen = sizeof(struct sockaddr_in6);
    } else {
        struct sockaddr_in *sin = (struct sockaddr_in *)out_addr;
        sin->sin_family = AF_INET;
        sin->sin_port = htons((uint16_t)port);
        if (addr && addr[0])
            sin->sin_addr = addr4;
        else
            sin->sin_addr.s_addr = htonl(INADDR_ANY);
        *out_addrlen = sizeof(struct sockaddr_in);
    }

    if (bind(fd, (struct sockaddr *)out_addr, *out_addrlen) < 0) {
        LOG_ERR("bind %s:%d: %s", addr ? addr : (af == AF_INET6 ? "::" : "0.0.0.0"), port,
                strerror(errno));
        close(fd);
        return -1;
    }

    LOG_INF("UDP socket bound to %s:%d",
            addr ? addr : (af == AF_INET6 ? "::" : "0.0.0.0"), port);
    return fd;
}

/* Control-API view of the receive-side offload counters (ctrl_rx_stats_fn).
 * The live numbers sit in the transport ctx while sp holds the totals of
 * whatever has already been harvested, so BOTH halves are added or the
 * control API under-reports. Nothing can be counted twice: the teardown
 * harvest runs after ctrl_socket_destroy, so no request survives to see a
 * ctx's numbers both live and accumulated. */
static void
svr_rx_stats(void *arg, uint64_t *receives, uint64_t *datagrams, uint64_t *queue_drops)
{
    server_platform_ctx_t *sp = (server_platform_ctx_t *)arg;
    mqvpn_bind_posix_stats_t st = {.struct_size = sizeof(st)};
    if (sp->bind_ctx) mqvpn_bind_posix_server_get_stats(sp->bind_ctx, &st);
    *receives = sp->gro_receives + st.rx_receives;
    *datagrams = sp->gro_datagrams + st.rx_datagrams;
    /* A property of the one listen socket, which outlives every control
     * request: nothing to accumulate across transport ctxs. */
    *queue_drops = st.rx_queue_drops;
}

int
linux_platform_run_server(const mqvpn_server_cfg_t *cfg)
{
    mqvpn_ignore_sigpipe();

    int rc = 1;
    server_platform_ctx_t sp;
    memset(&sp, 0, sizeof(sp));
    sp.tun.fd = -1;
    sp.udp_fd = -1;
    sp.tun_offload = cfg->tun_offload;
    sp.tun_gro = cfg->tun_gro;

    if (cfg->tun_name) snprintf(sp.tun.name, sizeof(sp.tun.name), "%s", cfg->tun_name);

    /* Create libmqvpn config */
    mqvpn_config_t *lib_cfg = mqvpn_config_new();
    if (!lib_cfg) {
        LOG_ERR("failed to allocate config");
        return 1;
    }

    mqvpn_config_set_listen(lib_cfg, cfg->listen_addr, cfg->listen_port);
    mqvpn_config_set_subnet(lib_cfg, cfg->subnet);
    if (cfg->subnet6) mqvpn_config_set_subnet6(lib_cfg, cfg->subnet6);
    if (cfg->cert_file && cfg->key_file)
        mqvpn_config_set_tls_cert(lib_cfg, cfg->cert_file, cfg->key_file);
    if (cfg->auth_key) mqvpn_config_set_auth_key(lib_cfg, cfg->auth_key);
    for (int i = 0; i < cfg->n_users; i++) {
        if (cfg->user_names[i] && cfg->user_keys[i]) {
            const char *uip = cfg->user_ips[i];
            if (mqvpn_config_add_user_ip(lib_cfg, cfg->user_names[i], cfg->user_keys[i],
                                         uip) != MQVPN_OK) {
                LOG_ERR("invalid user '%s' (fixed IP %s)", cfg->user_names[i],
                        uip ? uip : "none");
                mqvpn_config_free(lib_cfg);
                return 1;
            }
        }
    }
    mqvpn_config_set_max_clients(lib_cfg, cfg->max_clients);
    /* main.c fills scheduler from the name table; the setter rejects others. */
    mqvpn_config_set_scheduler(lib_cfg, (mqvpn_scheduler_t)cfg->scheduler);
    mqvpn_config_set_allow_client_scheduler(lib_cfg, cfg->allow_client_scheduler);
    mqvpn_config_set_cc(lib_cfg, (mqvpn_cc_t)cfg->cc);
    mqvpn_config_set_reinjection(lib_cfg, (mqvpn_reinjection_t)cfg->reinjection);
    mqvpn_config_set_reinjection_deadline_params(lib_cfg, cfg->reinj_srtt_factor_pct,
                                                 cfg->reinj_hard_deadline_ms,
                                                 cfg->reinj_deadline_lower_bound_ms);
    mqvpn_config_set_redundant_dedup(lib_cfg, cfg->redundant_dedup);
    mqvpn_config_set_init_max_path_id(lib_cfg, cfg->init_max_path_id);
    mqvpn_config_set_bbr2_fast_convergence(lib_cfg, cfg->bbr2_fast_convergence);
    mqvpn_config_set_bbr2_rttvar_compensation(lib_cfg, cfg->bbr2_rttvar_compensation);
    mqvpn_config_set_tun_mtu(lib_cfg, cfg->tun_mtu);
    mqvpn_config_set_path_mtu(lib_cfg, cfg->path_mtu);
    mqvpn_config_set_pmtud(lib_cfg, cfg->pmtud);
    mqvpn_config_apply_reorder(lib_cfg,
                               &cfg->reorder); /* INI [Reorder]/[ReorderRule] bridge */
    mqvpn_config_apply_hybrid(lib_cfg, &cfg->hybrid); /* INI [Hybrid] bridge */
    /* Unconditional: 0 is a meaningful explicit-disable, not "unset". */
    mqvpn_config_set_udp_gso(lib_cfg, cfg->udp_gso);

    mqvpn_config_set_log_level(lib_cfg, (mqvpn_log_level_t)cfg->log_level);

    /* Create server callbacks */
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = svr_cb_tun_output;
    cbs.tunnel_config_ready = svr_cb_tunnel_config_ready;
    cbs.log = svr_cb_log;
    cbs.egress_fd_register = platform_egress_fd_register;
    cbs.egress_fd_unregister = platform_egress_fd_unregister;
    cbs.egress_dst_is_local = platform_egress_dst_is_local;

    /* Create server */
    sp.server = mqvpn_server_new(lib_cfg, &cbs, &sp);
    mqvpn_config_free(lib_cfg);
    if (!sp.server) {
        LOG_ERR("failed to create mqvpn server");
        return 1;
    }

    /* Egress fd registry (hybrid TCP lane, D1). Sized from the same budget
     * tcp_egress.c will itself enforce, so the two caps cannot drift. */
    sp.n_egress_fds = mqvpn_server_egress_fd_budget(sp.server);
    if (sp.n_egress_fds > 0) {
        sp.egress_fds = calloc((size_t)sp.n_egress_fds, sizeof(*sp.egress_fds));
        if (!sp.egress_fds) {
            LOG_ERR("failed to allocate egress fd registry");
            goto cleanup;
        }
        for (int i = 0; i < sp.n_egress_fds; i++)
            sp.egress_fds[i].fd = -1;
    } else {
        sp.n_egress_fds = 0;
    }

    /* Create UDP socket */
    struct sockaddr_storage local_addr;
    socklen_t local_addrlen;
    sp.udp_fd = svr_create_udp_socket(cfg->listen_addr, cfg->listen_port, &local_addr,
                                      &local_addrlen);
    if (sp.udp_fd < 0) goto cleanup;
    /* without DF a fragmented probe could be acknowledged and raise the size
     * beyond what the path carries */
    if (cfg->pmtud && mqvpn_socket_set_dontfrag(sp.udp_fd, local_addr.ss_family) < 0) {
        LOG_ERR("cannot set DF on the UDP socket, which PMTUD needs: %s",
                strerror(errno));
        goto cleanup;
    }

    mqvpn_bind_posix_opts_t bopts = {0};
    bopts.struct_size = sizeof(bopts);
    bopts.udp_gso = cfg->udp_gso;
    bopts.udp_gro = cfg->udp_gro;
    /* The bind's default (7 MiB, forced past rmem_max/wmem_max when
     * privileged), as on every client path: this one socket takes every
     * client's traffic, and each overflow of its receive queue drops a whole
     * GRO batch of datagrams that nothing retransmits. */
    bopts.socket_buf_bytes = 0;
    snprintf(bopts.tag, sizeof(bopts.tag), "server");
    if (mqvpn_bind_posix_server_new(sp.udp_fd, &bopts, &sp.bind_ctx) != MQVPN_OK) {
        LOG_ERR("server transport setup failed");
        goto cleanup;
    }
    if (cfg->udp_gro) {
        /* marker asserted by scripts/ci_e2e/run_udp_gso_config_test.sh */
        if (mqvpn_bind_posix_server_gro_enabled(sp.bind_ctx))
            LOG_INF("udp-gro: enabled");
        else
            LOG_INF("udp-gro: unavailable (%s); receiving one datagram per syscall",
                    strerror(mqvpn_bind_posix_server_gro_errno(sp.bind_ctx)));
    }
    if (mqvpn_server_set_transport(sp.server, mqvpn_bind_posix_server_ops(), sp.bind_ctx,
                                   (struct sockaddr *)&local_addr,
                                   local_addrlen) != MQVPN_OK) {
        LOG_ERR("server transport install failed");
        mqvpn_bind_posix_server_free(sp.bind_ctx); /* refused: still ours */
        sp.bind_ctx = NULL;
        goto cleanup;
    }

    /* Create event base */
    sp.eb = event_base_new();
    if (!sp.eb) {
        LOG_ERR("event_base_new failed");
        goto cleanup;
    }

    /* Start server (triggers tunnel_config_ready → TUN creation) */
    if (mqvpn_server_start(sp.server) != MQVPN_OK) {
        LOG_ERR("server start failed");
        goto cleanup;
    }

    /* Register socket read event */
    sp.ev_socket =
        event_new(sp.eb, sp.udp_fd, EV_READ | EV_PERSIST, svr_on_socket_read, &sp);
    event_add(sp.ev_socket, NULL);

    /* Signal handlers */
    mqvpn_stop_signals_add(&sp.stop_signals, sp.eb, svr_on_signal, &sp);

    /* Tick timer */
    sp.ev_tick = event_new(sp.eb, -1, 0, svr_on_tick, &sp);
    svr_schedule_next_tick(&sp);

    /* Control API (optional) */
    if (cfg->control_port > 0) {
        /* sp outlives the control socket (both are torn down in this
         * function's cleanup, ctrl first), so lending the RX-counter getter
         * is safe: it reads the transport ctx and sp's accumulators, both
         * still alive, from this same event loop. */
        sp.ctrl = ctrl_socket_create(sp.eb, cfg->control_addr, cfg->control_port,
                                     sp.server, svr_rx_stats, &sp);
        if (!sp.ctrl) LOG_WRN("control API setup failed — continuing without it");
    }

    LOG_INF("mqvpn server ready — listening on %s:%d, subnet %s",
            cfg->listen_addr ? cfg->listen_addr : "0.0.0.0", cfg->listen_port,
            cfg->subnet);

    event_base_dispatch(sp.eb);
    rc = 0;

cleanup:
    /* Teardown contract (same as the client): RX quiesced (dispatch returned),
     * harvest the transport's RX counters BEFORE server_destroy finalises the
     * ctx, then destroy (final flush still sends on the open fd), then close
     * the fd and emit the udp-rx line. */
    LOG_INF("server shutting down");
    ctrl_socket_destroy(sp.ctrl);
    if (sp.bind_ctx) {
        mqvpn_bind_posix_stats_t st = {.struct_size = sizeof(st)};
        mqvpn_bind_posix_server_get_stats(sp.bind_ctx, &st);
        sp.gro_receives += st.rx_receives;
        sp.gro_datagrams += st.rx_datagrams;
    }

    /* Library teardown FIRST, while the TUN, the UDP socket and the egress
     * fd registry are all still alive: the destroy-time deferred flush
     * drives the engine, and connection teardown can invoke tun_output
     * (needs the TUN open) and egress_fd_unregister (scans the registry)
     * in addition to sending on udp_fd. The old order destroyed the TUN
     * first, so those late writes went to a closed — possibly recycled —
     * fd. After destroy returns no callback can fire, and the platform
     * frees everything at its leisure. */
    if (sp.server) mqvpn_server_destroy(sp.server);
    sp.server = NULL;
    sp.bind_ctx = NULL; /* finalised by destroy */
    if (sp.udp_fd >= 0) close(sp.udp_fd);

    /* Receive-side offload summary. Same harvest-before-destroy contract as
     * the client's line, but emitted AFTER the fd close rather than before
     * it: the numbers came off the ctx in the harvest above, so neither
     * order can change them. */
    LOG_INF(UDP_RX_LINE_FMT, sp.gro_receives, sp.gro_datagrams, cfg->udp_gro);

    if (sp.tun_up) {
        if (sp.ev_tun) {
            event_del(sp.ev_tun);
            event_free(sp.ev_tun);
        }
        mqvpn_tun_destroy(&sp.tun);
    }
    if (sp.ev_socket) {
        event_del(sp.ev_socket);
        event_free(sp.ev_socket);
    }
    if (sp.ev_tick) {
        event_del(sp.ev_tick);
        event_free(sp.ev_tick);
    }
    mqvpn_stop_signals_free(&sp.stop_signals);
    /* After server destroy: teardown may call egress_fd_unregister for any
     * still-open egress fds, which scans this registry — free it only once
     * the server is gone (but before the event base the events belong to). */
    if (sp.egress_fds) {
        for (int i = 0; i < sp.n_egress_fds; i++) {
            if (sp.egress_fds[i].ev) {
                event_del(sp.egress_fds[i].ev);
                event_free(sp.egress_fds[i].ev);
            }
        }
        free(sp.egress_fds);
        sp.egress_fds = NULL;
        sp.n_egress_fds = 0;
    }
    if (sp.eb) event_base_free(sp.eb);

    return rc;
}
