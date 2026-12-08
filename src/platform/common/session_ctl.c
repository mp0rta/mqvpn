// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "session_ctl.h"
#include "cmp_error.h"
#include "log.h"

#include <event2/event.h>

#include <stdio.h>
#include <stdlib.h>

/* The one piece of scheduled work; only the ops, on_state and flush write it. */
typedef enum {
    SC_NONE = 0,
    SC_STOP,        /* requested: clear the reason, ask the library to close, stop */
    SC_STOP_CLOSED, /* the library closed by itself: stop, keep the reason */
    SC_START,
    SC_RESTART
} sc_pending_t;

struct session_ctl {
    struct event_base *eb; /* NULL in unit tests */
    struct event *timer;   /* NULL without an event base */
    const session_ctl_ops_t *ops;
    void *pctx;
    mgmt_obs_t *obs;
    const mqvpn_client_cfg_t *startup;
    const mqvpn_client_cfg_source_t *src;
    int persistent;
    mgmt_control_t control;

    sc_pending_t pending;
    const mqvpn_client_cfg_t *start_cfg; /* for SC_START: startup or owned */
    const mqvpn_client_cfg_t *cfg;       /* current or last; owned unless startup */

    int closing; /* inside flush or request_exit: a CLOSED schedules nothing */
    int requested_close;
    int fresh; /* persistent: the next transition is the session's first */
    int exit_requested;
    int cleanup_failed;
    uint64_t generation; /* last number reserved; never decremented */
};

static void
release_cfg(session_ctl_t *sc, const mqvpn_client_cfg_t *cfg)
{
    if (cfg && cfg != sc->startup) sc->src->release((mqvpn_client_cfg_t *)cfg);
}

static void
on_timer(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    (void)what;
    session_ctl_flush(arg);
}

static void
schedule(session_ctl_t *sc, sc_pending_t p)
{
    sc->pending = p;
    if (sc->timer) {
        struct timeval now = {0, 0};
        evtimer_add(sc->timer, &now);
    }
}

static void
drop_pending_start(session_ctl_t *sc)
{
    if (sc->pending != SC_START) return;
    release_cfg(sc, sc->start_cfg);
    sc->start_cfg = NULL;
    sc->pending = SC_NONE;
}

static void
mark_exit(session_ctl_t *sc)
{
    sc->exit_requested = 1;
    if (sc->eb) event_base_loopbreak(sc->eb);
}

/* Every stop() goes through here: a failed cleanup ends the process and no
 * start or stop runs after it. */
static void
do_stop(session_ctl_t *sc)
{
    if (sc->cleanup_failed) return;
    if (sc->ops->stop(sc->pctx) == 0) return;
    sc->cleanup_failed = 1;
    /* the default mode names it after the loop */
    if (sc->persistent) LOG_ERR("session control: session cleanup failed, exiting");
    mark_exit(sc);
}

static void
request_close(session_ctl_t *sc)
{
    int was = sc->closing;
    sc->requested_close = 1;
    sc->closing = 1; /* the close reports CLOSED synchronously */
    sc->ops->request_close(sc->pctx);
    sc->closing = was;
}

/* Starts a session with cfg, which becomes the current config. */
static void
begin(session_ctl_t *sc, const mqvpn_client_cfg_t *cfg)
{
    if (sc->exit_requested) {
        if (cfg != sc->cfg) release_cfg(sc, cfg);
        return;
    }
    /* published here, not at accept: the old session's teardown keeps its number */
    mgmt_obs_set_generation(sc->obs, sc->generation);
    if (cfg != sc->cfg) { /* swap first: the provider reads sc->cfg */
        const mqvpn_client_cfg_t *old = sc->cfg;
        sc->cfg = cfg;
        release_cfg(sc, old);
    }
    mgmt_obs_session_reset(sc->obs);
    sc->requested_close = 0;
    sc->fresh = sc->persistent;
    session_start_result_t r = sc->ops->start(sc->pctx, cfg);
    if (r == SESSION_START_OK) return;
    do_stop(sc);
    if (sc->obs->s.last_error_code == 0) {
        if (r == SESSION_START_E_RESOLVE)
            mgmt_obs_on_start_failed(sc->obs, CMP_E_DNS_RESOLUTION_FAILED,
                                     "could not resolve the server address", 1,
                                     mgmt_obs_now_ms());
        else
            mgmt_obs_on_start_failed(sc->obs, CMP_E_ENGINE_FAILED, "session setup failed",
                                     1, mgmt_obs_now_ms());
    }
    if (!sc->persistent) mark_exit(sc);
}

void
session_ctl_flush(session_ctl_t *sc)
{
    sc_pending_t p = sc->pending;
    const mqvpn_client_cfg_t *start_cfg = sc->start_cfg;
    if (p == SC_NONE) return;
    sc->pending = SC_NONE;
    sc->start_cfg = NULL;
    int was = sc->closing;
    sc->closing = 1;
    switch (p) {
    case SC_STOP:
    case SC_RESTART:
        mgmt_obs_clear_error(sc->obs); /* a reason left from a retry wait */
        request_close(sc);
        do_stop(sc);
        /* same flush: no request is dispatched between the stop and the start */
        if (p == SC_RESTART) begin(sc, sc->cfg);
        break;
    case SC_STOP_CLOSED: do_stop(sc); break;
    case SC_START: begin(sc, start_cfg); break;
    case SC_NONE: break;
    }
    sc->closing = was;
}

static int
c_connect(void *ctx, const char *cfg_json, uint64_t *generation, char *err, size_t errlen)
{
    session_ctl_t *sc = ctx;
    if (sc->ops->has_session(sc->pctx) || sc->pending == SC_START ||
        sc->pending == SC_RESTART)
        return CMP_E_SESSION_ACTIVE;
    const mqvpn_client_cfg_t *cfg = sc->startup;
    if (!cfg_json) {
        if (!cfg->server_addr || !cfg->server_addr[0]) {
            snprintf(err, errlen, "no server address in the startup configuration");
            return CMP_E_CONFIG_INVALID;
        }
    } else {
        mqvpn_client_cfg_t *out = NULL;
        if (sc->src->from_json(cfg_json, sc->startup, &out, err, errlen) != 0)
            return CMP_E_CONFIG_INVALID;
        cfg = out;
    }
    LOG_INF("session control: %s requested", "connect");
    sc->start_cfg = cfg;
    schedule(sc, SC_START);
    *generation = ++sc->generation;
    return 0;
}

static int
c_disconnect(void *ctx)
{
    session_ctl_t *sc = ctx;
    LOG_INF("session control: %s requested", "disconnect");
    if (sc->pending == SC_START)
        drop_pending_start(sc); /* never started: nothing to stop */
    else if (sc->ops->has_session(sc->pctx) && sc->pending != SC_STOP_CLOSED)
        schedule(sc, SC_STOP);
    return 0;
}

static int
c_reconnect(void *ctx, uint64_t *generation)
{
    session_ctl_t *sc = ctx;
    if (!sc->ops->has_session(sc->pctx)) return CMP_E_NOT_CONNECTED;
    LOG_INF("session control: %s requested", "reconnect");
    schedule(sc, SC_RESTART);
    *generation = ++sc->generation;
    return 0;
}

static void
c_flush(void *ctx)
{
    session_ctl_flush(ctx);
}

static int
c_pending(void *ctx)
{
    return ((session_ctl_t *)ctx)->pending != SC_NONE;
}

session_ctl_t *
session_ctl_new(struct event_base *eb, const session_ctl_ops_t *ops, void *pctx,
                mgmt_obs_t *obs, const mqvpn_client_cfg_t *startup,
                const mqvpn_client_cfg_source_t *src, int persistent)
{
    session_ctl_t *sc = calloc(1, sizeof(*sc));
    if (!sc) return NULL;
    if (eb && !(sc->timer = evtimer_new(eb, on_timer, sc))) {
        free(sc);
        return NULL;
    }
    sc->eb = eb;
    sc->ops = ops;
    sc->pctx = pctx;
    sc->obs = obs;
    sc->startup = startup;
    sc->src = src;
    sc->persistent = persistent;
    sc->cfg = startup;
    sc->control =
        (mgmt_control_t){sc, c_connect, c_disconnect, c_reconnect, c_flush, c_pending};
    return sc;
}

void
session_ctl_free(session_ctl_t *sc)
{
    if (!sc) return;
    if (sc->timer) event_free(sc->timer);
    drop_pending_start(sc);
    release_cfg(sc, sc->cfg);
    free(sc);
}

const mgmt_control_t *
session_ctl_control(session_ctl_t *sc)
{
    return sc->persistent ? &sc->control : NULL;
}

void
session_ctl_connect_startup(session_ctl_t *sc)
{
    sc->start_cfg = sc->startup;
    schedule(sc, SC_START);
    ++sc->generation;
}

void
session_ctl_on_state(session_ctl_t *sc, mqvpn_client_state_t old_s,
                     mqvpn_client_state_t new_s)
{
    if (sc->fresh) old_s = MQVPN_STATE_CLOSED;
    sc->fresh = 0;
    mgmt_obs_on_state(sc->obs, old_s, new_s, mgmt_obs_mono_ms(), mgmt_obs_now_ms());
    if (new_s != MQVPN_STATE_CLOSED) return;
    if (!sc->persistent)
        mark_exit(sc);
    else if (!sc->closing && sc->pending == SC_NONE)
        schedule(sc, SC_STOP_CLOSED);
}

int
session_ctl_on_tunnel_closed(session_ctl_t *sc, mqvpn_error_t reason, int setup_failed,
                             const char *timeout_msg)
{
    if (setup_failed) { /* the real reason, whatever was recorded before */
        mgmt_obs_clear_error(sc->obs);
        mgmt_obs_on_start_failed(sc->obs, CMP_E_TUN_UNAVAILABLE, "tunnel setup failed", 0,
                                 mgmt_obs_now_ms());
        return 1;
    }
    if (sc->requested_close || reason == MQVPN_OK) return 0;
    if (reason == MQVPN_ERR_CLOSED && timeout_msg)
        mgmt_obs_on_handshake_timeout(sc->obs, timeout_msg);
    else
        mgmt_obs_on_closed(sc->obs, reason);
    return 1;
}

void
session_ctl_on_reconnect_scheduled(session_ctl_t *sc, int delay_sec)
{
    mgmt_obs_on_reconnect_scheduled(sc->obs, delay_sec, mgmt_obs_mono_ms(),
                                    mgmt_obs_now_ms());
}

void
session_ctl_on_redundant(session_ctl_t *sc, int paused)
{
    mgmt_obs_on_redundant(sc->obs, paused, mgmt_obs_now_ms());
}

void
session_ctl_request_exit(session_ctl_t *sc)
{
    mark_exit(sc);
    drop_pending_start(sc);
    request_close(sc);
}

int
session_ctl_exit_requested(const session_ctl_t *sc)
{
    return sc->exit_requested;
}

void
session_ctl_shutdown(session_ctl_t *sc)
{
    if (sc->ops->has_session(sc->pctx)) do_stop(sc);
}

int
session_ctl_exit_code(const session_ctl_t *sc)
{
    return sc->persistent && sc->cleanup_failed;
}

const mqvpn_client_cfg_t *
session_ctl_cfg(const session_ctl_t *sc)
{
    return sc->cfg;
}
