// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * session_ctl.h — the one owner of the client session's lifetime on the
 * desktop platforms: the scheduled stop/start, the exit request, the session
 * config and the management side of the client callbacks. The session
 * methods only schedule; session_ctl_flush() does the work. A request's reply
 * is queued on the caller's connection before that work runs, so on one
 * connection it precedes every event the request causes; it is not guaranteed
 * to arrive before the start. Event loop thread only.
 */
#ifndef MQVPN_SESSION_CTL_H
#define MQVPN_SESSION_CTL_H

#include "libmqvpn.h"
#include "mgmt_obs.h"
#include "mgmt_provider.h"
#include "vpn_client.h"

struct event_base;

typedef struct session_ctl session_ctl_t;
typedef enum {
    SESSION_START_OK = 0,
    SESSION_START_E_RESOLVE, /* reported as 1005 */
    SESSION_START_E_SETUP    /* reported as 1014 */
} session_start_result_t;

typedef struct {
    /* Starts a session with cfg. On failure the platform leaves whatever it
     * opened in place; session_ctl calls stop() next and records why. */
    session_start_result_t (*start)(void *pctx, const mqvpn_client_cfg_t *cfg);
    /* Releases everything the session holds, whether or not the client was
     * created. 0 = clean, -1 = cleanup failed. Never called from a client
     * callback. */
    int (*stop)(void *pctx);
    /* Asks the library to close (mqvpn_client_disconnect; nothing when there
     * is no client). */
    void (*request_close)(void *pctx);
    int (*has_session)(void *pctx);
} session_ctl_ops_t;

/* eb may be NULL (unit tests drive session_ctl_flush themselves). obs,
 * startup and src must outlive the object. */
session_ctl_t *session_ctl_new(struct event_base *eb, const session_ctl_ops_t *ops,
                               void *pctx, mgmt_obs_t *obs,
                               const mqvpn_client_cfg_t *startup,
                               const mqvpn_client_cfg_source_t *src, int persistent);
void session_ctl_free(session_ctl_t *sc); /* releases the owned cfg; stops nothing */

/* The ops for the protocol core, or NULL when not persistent (no session
 * methods in the default mode). The pointer lives as long as sc. */
const mgmt_control_t *session_ctl_control(session_ctl_t *sc);
/* Schedules a start with the startup config (startup autoconnect). */
void session_ctl_connect_startup(session_ctl_t *sc);

/* The management side of the client callbacks, the same on every OS: each
 * reads the clocks and records into obs. on_state also acts on CLOSED:
 * persistent = schedule the stop and stay; not persistent = request the exit. */
/* Persistent mode: the first transition of a session is recorded as coming
 * from CLOSED (a new client starts in IDLE, which would read "starting"). */
void session_ctl_on_state(session_ctl_t *sc, mqvpn_client_state_t old_s,
                          mqvpn_client_state_t new_s);
/* setup_failed: the platform aborted the tunnel setup (reported as 1003).
 * timeout_msg: NULL, or the message of a handshake that timed out (a
 * MQVPN_ERR_CLOSED reason is then reported as 1004 with it). A requested
 * close records nothing. Returns 1 when a failure was recorded (not a
 * requested close), else 0. */
int session_ctl_on_tunnel_closed(session_ctl_t *sc, mqvpn_error_t reason,
                                 int setup_failed, const char *timeout_msg);
void session_ctl_on_reconnect_scheduled(session_ctl_t *sc, int delay_sec);
void session_ctl_on_redundant(session_ctl_t *sc, int paused);

/* A stop signal or a fatal condition: drops any scheduled start, asks for a
 * requested close, and breaks the loop. Recorded even while a stop is
 * scheduled or running; survives it. */
void session_ctl_request_exit(session_ctl_t *sc);
int session_ctl_exit_requested(const session_ctl_t *sc);
void session_ctl_flush(session_ctl_t *sc);
/* After the loop: stops the session if there is one. */
void session_ctl_shutdown(session_ctl_t *sc);
/* Persistent mode: 1 after any failed cleanup, else 0. Default mode: always 0
 * (the caller keeps today's exit code rules). */
int session_ctl_exit_code(const session_ctl_t *sc);
/* The settings status reads: the session's, else the last one's, else startup. */
const mqvpn_client_cfg_t *session_ctl_cfg(const session_ctl_t *sc);

#endif /* MQVPN_SESSION_CTL_H */
