// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * platform_darwin.c — Darwin (macOS) platform layer for libmqvpn
 *
 * Bridges libmqvpn (sans-I/O) with Darwin-specific I/O:
 *   - libevent event loop driving tick()
 *   - utun device creation and I/O (tun_utun.c)
 *   - UDP path sockets, one slot each (path_table.c); datagrams go through the bundled
 *     POSIX transport (mqvpn_bind_posix), one syscall per datagram here
 *   - Signal handling (posix/stop_signals.h)
 *
 * Structurally cloned from platform_linux.c's client run loop. Client mode
 * is fully wired: routing, killswitch, and DNS are ported (routing.c,
 * killswitch.c, dns.c) and main.c dispatches to darwin_platform_run_client
 * on __APPLE__. Server mode and the control socket are intentionally NOT
 * ported here — server mode is not built on macOS in v1.
 *
 * This platform layer compiles in the darwin CI job (macos-14) but has not
 * yet run on real Darwin hardware, so hardware verification (route(8)/
 * networksetup(8)/pfctl(8) output shapes, utun ioctls, PF_ROUTE event
 * decoding) is still pending — see the UNVERIFIED notes in
 * routing.c/dns.c/killswitch.c/route_mon.c.
 */

#ifdef __APPLE__

#  include "platform_internal.h"
#  include "platform_darwin.h"
#  include "route_mon.h"
#  include "vpn_client.h"
#  include "log.h"
#  include "mgmt_runtime.h"
#  include "session_ctl.h"
#  include "mgmt_provider_common.h"
#  include "platform/path_line.h"
#  include "mqvpn_internal.h" /* mqvpn_config_apply_reorder (INI reorder bridge) */

#  include <stdio.h>
#  include <inttypes.h>
#  include <stdlib.h>
#  include <string.h>
#  include <unistd.h>
#  include <errno.h>
#  include <signal.h>
#  include <fcntl.h>
#  include <sys/file.h>
#  include <sys/socket.h>
#  include <netinet/in.h>
#  include <net/if.h>

#  define STATUS_INTERVAL_SEC 30
#  define BULK_READ_COUNT     64
#  define TUN_BUF_SIZE        65536
static void status_log_cb(evutil_socket_t fd, short what, void *arg);

/* ================================================================
 *  Socket pinning to a specific egress interface
 * ================================================================ */

/* Pin an outgoing UDP socket to the given interface via IP_BOUND_IF /
 * IPV6_BOUND_IF. Symmetric to linux_pin_socket_to_iface() in
 * platform_linux.c / win_pin_socket_to_iface() in platform_windows.c.
 * Returns 0 on success, -1 on failure. The caller decides whether
 * failure is fatal. */
int
darwin_pin_socket_to_iface(int fd, const char *ifname, sa_family_t af)
{
    unsigned int idx = if_nametoindex(ifname);
    if (!idx) {
        LOG_WRN("if_nametoindex('%s'): %s", ifname, strerror(errno));
        return -1;
    }

    int opt = (af == AF_INET6) ? IPV6_BOUND_IF : IP_BOUND_IF;
    int lvl = (af == AF_INET6) ? IPPROTO_IPV6 : IPPROTO_IP;
    if (setsockopt(fd, lvl, opt, &idx, sizeof(idx)) < 0) {
        LOG_WRN("setsockopt(%s, '%s'): %s",
                (af == AF_INET6) ? "IPV6_BOUND_IF" : "IP_BOUND_IF", ifname,
                strerror(errno));
        return -1;
    }
    return 0;
}

/* ================================================================
 *  libmqvpn callbacks
 * ================================================================ */

/* Forward declarations for event handlers (on_socket_read, the read callback
 * platform_path_arm() installs, is declared in platform_internal.h) */
static void on_tun_read(evutil_socket_t fd, short what, void *arg);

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
    if (mqvpn_tun_create(&p->tun, p->tun_name_cfg) < 0) {
        LOG_ERR("TUN create failed");
        goto fail;
    }

    /* Darwin deviation: utun auto-allocation can hand back a name that
     * differs from what was requested (tun_name_cfg), discovered only now
     * by mqvpn_tun_create(). dns.tun_name was seeded from the requested
     * name at start-up, before the real name was knowable — reseed it here
     * from the kernel-discovered p->tun.name, before any of the DNS/route/
     * killswitch setup below runs. (Audited: routing.c/killswitch.c key off
     * p->tun.name directly at call time, not a pre-snapshot, so they need
     * no equivalent reseed once ported.) */
    snprintf(p->dns.tun_name, sizeof(p->dns.tun_name), "%s", p->tun.name);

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
    if (setup_killswitch(p) < 0) {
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

    /* Start periodic dropped-path re-add timer. Carrier-up route events
     * fire only once and `netmon_try_readd_removed_path()` can fail synchronously
     * (e.g. re-adding is deferred while the interface has no route to the
     * server yet). Without this timer the slot
     * would sit in CLOSED_DROPPED indefinitely — no further route event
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
    cleanup_killswitch(p);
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
        cleanup_killswitch(p);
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

    for (int i = 0; i < BULK_READ_COUNT; i++) {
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
     * scan: nothing on the receive path mutates the table — the route
     * monitor's re-add runs from its own libevent event, never reentrantly
     * here. */
    platform_path_t *s = (platform_path_t *)arg;
    platform_ctx_t *p = s->p;

    if (!s->bind_ctx) {
        /* Unreachable by construction: a read event is armed only after
         * add_path succeeded (startup loop, route-monitor re-add), and
         * platform_path_close_socket frees it before the transport is
         * released. Kept anyway: were an invariant ever broken, a
         * level-triggered event on a socket nobody drains would spin at
         * 100 % CPU — disarming it turns that into this one WARN. */
        LOG_WRN("path rx: no transport for fd=%d, disarming its event", (int)fd);
        platform_path_disarm(s);
        return;
    }
    /* Budget and delivery live in the bind (one datagram per receive off
     * Linux). A hard error is ignored, as before: the route monitor owns
     * drop detection. */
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
 *  Main entry point: darwin_platform_run_client
 * ================================================================ */

/* Single-instance gate. The per-host state this client owns is all keyed
 * by FIXED names — the pf anchor (MQVPN_PF_ANCHOR), the DNS backup path,
 * the startup stale-recovery flush — so two concurrent instances corrupt
 * each other: most acutely, a second process's unconditional startup
 * anchor flush silently disarms the first instance's live kill switch
 * (the DNS side is flock-protected; the anchor has no equivalent).
 * flock() is released by the kernel the moment the holder dies, so a
 * crash can never wedge future startups. The returned fd is deliberately
 * held open (never closed) for the process lifetime. */
static int
acquire_instance_lock(void)
{
    const char *path = "/var/run/mqvpn.lock";
    int fd = open(path, O_CREAT | O_RDWR | O_CLOEXEC, 0644);
    if (fd < 0) {
        int e = errno;
        LOG_ERR("cannot open instance lock %s: %s", path, strerror(e));
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) < 0) {
        LOG_ERR("another mqvpn instance is already running (lock: %s)", path);
        close(fd);
        return -1;
    }
    return fd;
}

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
    ctx->rt_fd = -1; /* 0 is a valid fd: close(rt_fd) on a zeroed ctx would
                      * close stdin */
}

/* Startup stale recovery (spec carve-out): a previous crash can leave
 * (a) persistent networksetup DNS changes with our backup file on disk,
 * (b) a loaded pf anchor blocking all egress. Recover both before any
 * network activity. The anchor flush is unconditional — setup_killswitch
 * is only reached at tunnel-up, which a stale blocking anchor can itself
 * prevent, and a restart without --kill-switch must still recover. Only
 * safe under the instance lock (see acquire_instance_lock). */
static void
restore_stale_host_state(void)
{
    mqvpn_dns_t dns;
    mqvpn_dns_init(&dns);
    if (mqvpn_dns_has_stale_backup(&dns)) {
        LOG_WRN("stale DNS backup found (previous crash?) - restoring");
        mqvpn_dns_restore_stale(&dns);
    }
    kill_switch_flush_stale_anchor();
}

/* One tunnel, from cfg to the first tick: everything that lives only while
 * the client is connected or reconnecting. ctx is as client_ctx_reset left
 * it, with an event base, and the caller holds the instance lock. Does not
 * drive the engine. On a failure the caller runs client_session_stop if
 * ctx->client is set and client_ctx_reset if not: the failures before the client exists
 * leave nothing open, but they do leave fields set. */
static session_start_result_t
client_session_start(platform_ctx_t *ctx, const mqvpn_client_cfg_t *cfg)
{
    ctx->server_port = cfg->server_port;
    ctx->killswitch_enabled = cfg->kill_switch;
    ctx->manage_routes = cfg->manage_routes;
    ctx->pmtud = cfg->pmtud;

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

    restore_stale_host_state();

    /* Resolve server address */
    if (mqvpn_resolve_host(cfg->server_addr, &ctx->server_addr, &ctx->server_addrlen) <
        0) {
        LOG_ERR("could not resolve server address: %s", cfg->server_addr);
        return SESSION_START_E_RESOLVE;
    }
    mqvpn_sa_set_port(&ctx->server_addr, (uint16_t)cfg->server_port);

    /* Fill server_ip_str here, not only in setup_routes(): killswitch.c
     * interpolates it into the pf server pass rule, and setup_routes() is
     * skipped entirely with --no-manage-routes — an empty host in
     * "pass out ... to <host> port = N" is valid pf syntax matching ANY
     * destination, i.e. a silent kill-switch bypass. */
    mqvpn_sa_ntop(&ctx->server_addr, ctx->server_ip_str, sizeof(ctx->server_ip_str));

    /* Create libmqvpn config */
    mqvpn_config_t *lib_cfg = mqvpn_config_new();
    if (!lib_cfg) {
        LOG_ERR("failed to allocate config");
        return SESSION_START_E_SETUP;
    }

    /* Shared CLI→library bridge (vpn_client.h). */
    if (mqvpn_platform_apply_client_config(lib_cfg, cfg) != MQVPN_OK) {
        /* the bridge has said which setting the library refused */
        mqvpn_config_free(lib_cfg);
        return SESSION_START_E_SETUP;
    }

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
            sa_family_t af = (sa_family_t)ctx->server_addr.ss_family;
            if (darwin_pin_socket_to_iface(s->fd, s->iface, af) < 0) {
                LOG_ERR("path[%d] iface pin failed for '%s'; --path values must "
                        "be valid interface names (see `ifconfig`)",
                        i, s->iface);
                return SESSION_START_E_SETUP;
            }
        }

        /* The transport ctx borrows the fd (closed at teardown, after the
         * library is gone) and applies the 7 MiB buffers the library used to
         * set. udp_gso / udp_gro are Linux-only and ignored here; left 0 so
         * the route monitor's re-add builds an identical ctx. */
        mqvpn_bind_posix_opts_t bopts = {0};
        bopts.struct_size = sizeof(bopts);
        bopts.socket_buf_bytes = 0;
        snprintf(bopts.tag, sizeof(bopts.tag), "%s", s->iface[0] ? s->iface : "path");
        void *tctx = NULL;
        if (mqvpn_bind_posix_path_new(s->fd, &bopts, &tctx) != MQVPN_OK) {
            LOG_ERR("path[%d] transport setup failed", i);
            return SESSION_START_E_SETUP;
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

    /* PF_ROUTE path recovery accelerator (non-fatal if fails) */
    setup_route_socket(ctx);

    /* Tick timer */
    ctx->ev_tick = event_new(ctx->eb, -1, 0, on_tick_timer, ctx);

    /* Connect */
    if (mqvpn_client_connect(ctx->client) != MQVPN_OK) {
        LOG_ERR("client connect failed");
        return SESSION_START_E_SETUP;
    }

    /* Schedule initial tick */
    schedule_next_tick(ctx);

    return SESSION_START_OK;
}

/* What client_session_stop could not put back, which it leaves set in ctx: a
 * DNS restore that left some service unreverted. */
static int
session_cleanup_failed(const platform_ctx_t *ctx)
{
    return ctx->dns.active;
}


/* Ends the tunnel client_session_start began (or began and failed after the
 * client was created). Returns 0 with ctx ready for another start. Returns
 * -1, with ctx not reset, when the host could not be put back and a second
 * start in this process would build on that: a DNS restore that left some service
 * unreverted keeps its backup and lock for a retry. */
static int
client_session_stop(platform_ctx_t *ctx)
{
    /* Library teardown FIRST, while every callback-owned platform object is
     * still alive: the destroy-time deferred flush drives the engine, which
     * can fire the same callbacks as normal operation — cb_state_changed
     * pauses/frees events and tears down the TUN, NULLing ctx fields as it
     * goes, exactly as it does for an in-loop close. Freeing those objects
     * before the destroy (the old order) handed the callbacks freed events
     * and a dead TUN. After destroy returns no callback can fire, and the
     * NULL guards below skip whatever the callbacks already released. Path
     * fds must also outlive the destroy (the flush sends on them), so
     * platform_paths_close_all stays below as well. destroy also finalises every
     * still-attached transport ctx — never call on_platform_path_released
     * after it. Darwin prints no udp-rx line, so its RX counters are not
     * harvested first. */
    mqvpn_client_destroy(ctx->client);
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

    if (ctx->ev_route) {
        event_del(ctx->ev_route);
        event_free(ctx->ev_route);
    }
    if (ctx->rt_fd >= 0) close(ctx->rt_fd);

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
darwin_platform_run_client(const mqvpn_client_cfg_t *cfg,
                           const mqvpn_client_cfg_source_t *src)
{
    /* stdout/stderr may be a pipe (`mqvpn ... | tee log`). Ctrl-C delivers
     * SIGINT to the whole foreground process group, so the pipe reader can
     * die before our graceful shutdown finishes logging — and with SIGPIPE
     * at its default disposition, the FIRST log write after that kills the
     * process before any cleanup runs, leaving the kill-switch anchor and
     * DNS overrides applied (hardware-reproduced on macOS 26.5: Ctrl-C
     * under tee left pf blocking all egress). Ignore process-wide: log
     * writes fail with EPIPE instead and cleanup completes. Fork children
     * (route(8)/networksetup(8)/pfctl(8)) inherit the SIG_IGN across exec
     * DELIBERATELY — they write diagnostics to the same dead pipe, and a
     * default disposition killed cleanup's `pfctl -F all` on its ALTQ
     * banner before the flush ran (hardware-reproduced), leaving the kill
     * switch loaded after exit. */
    mqvpn_ignore_sigpipe();

    int rc = 1;
    int persistent = cfg->client_mgmt_persistent;
    mgmt_runtime_t mgmt = {0};
    mgmt_provider_t prov;
    mqvpn_stop_signals_t stop_signals = {0}; /* the process's, across sessions */
    platform_ctx_t ctx = {0};
    client_ctx_reset(&ctx);

    /* Single-instance gate — MUST precede every restore_stale_host_state():
     * its unconditional anchor flush is only safe when no other instance is
     * running. The fd stays open until process exit
     * (kernel releases the flock on death, including crashes). */
    if (acquire_instance_lock() < 0) return 1;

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
    if (persistent) restore_stale_host_state();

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

#endif /* __APPLE__ */
