// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mgmt_obs.h — what the management endpoint reports about the session and
 * cannot read back from libmqvpn: when it connected, how often it
 * reconnected, the last error, the retry deadline. Fed from the platform's
 * existing callbacks; times are passed in so it can be tested. Durations come
 * from the monotonic clock (mgmt_obs_mono_ms()), so no step of the wall clock
 * changes them. The two instants (connected, next retry) are the wall-clock
 * time recorded at the event: kept as recorded while the wall clock agrees
 * with the monotonic clock to within the tolerance, replaced once when not.
 */
#ifndef MQVPN_MGMT_OBS_H
#define MQVPN_MGMT_OBS_H

#include "libmqvpn.h"

#include <stdint.h>

struct mgmt_events;
struct mgmt_path_error; /* mgmt_path_error_t, mgmt_provider.h */

typedef struct { /* everything that belongs to one session */
    uint64_t connected_mono_ms, next_retry_mono_ms;
    /* wall clock at the same events, kept so repeated reads report one value */
    uint64_t connected_wall_ms, next_retry_wall_ms;
    uint32_t reconnect_count;
    int established_once;
    int32_t last_error_code;  /* CMP code, 0 = none */
    char last_error_msg[128]; /* display text, "" = none */
    int has_server_scheduler, server_scheduler;
    int redundant_paused; /* redundant mode sends without copies */
} mgmt_obs_session_t;

typedef struct {
    uint64_t started_mono_ms; /* process */
    /* process; the session start the values in s belong to, 0 = none yet */
    uint64_t generation;
    struct mgmt_events *events; /* process; NULL = events are not recorded */
    mgmt_obs_session_t s;
} mgmt_obs_t;

/* A new session starts: o->s = (mgmt_obs_session_t){0}. */
void mgmt_obs_session_reset(mgmt_obs_t *o);
/* Sets o->generation and stamps the events recorded from now on with it. */
void mgmt_obs_set_generation(mgmt_obs_t *o, uint64_t g);
/* Forget the last error (a requested close is not a failure). */
void mgmt_obs_clear_error(mgmt_obs_t *o);
/* The start of a session failed before the library could report it, or the
 * tunnel setup was aborted. Sets last_error unless one is already set, and
 * records a session.closed event (severity error, previous_state "closed")
 * when emit_event is non-zero. */
void mgmt_obs_on_start_failed(mgmt_obs_t *o, int cmp_code, const char *message,
                              int emit_event, uint64_t wall_ms);

void mgmt_obs_on_state(mgmt_obs_t *o, mqvpn_client_state_t old_s,
                       mqvpn_client_state_t new_s, uint64_t mono_ms, uint64_t wall_ms);
/* Records a non-OK reason as its CMP code and libmqvpn's text for it. */
void mgmt_obs_on_closed(mgmt_obs_t *o, mqvpn_error_t reason);
/* The server never answered the handshake: records 1004 with message. */
void mgmt_obs_on_handshake_timeout(mgmt_obs_t *o, const char *message);
void mgmt_obs_on_reconnect_scheduled(mgmt_obs_t *o, int delay_sec, uint64_t mono_ms,
                                     uint64_t wall_ms);
/* Path status change, or with changed = 0 the report of a path that did not
 * come up in a failed attempt (no state change); iface_utf8 may be NULL or not
 * valid UTF-8 (reported as "").
 * err: the path's last_error; NULL or code 0 = none (no data.last_error). */
void mgmt_obs_on_path_event(mgmt_obs_t *o, mqvpn_path_handle_t handle,
                            mqvpn_path_status_t status, int changed,
                            const char *iface_utf8, const struct mgmt_path_error *err,
                            uint64_t wall_ms);
/* Redundant mode stopped (paused != 0) or resumed copies. Records a
 * multipath.redundant_paused / _resumed event when the value changes. */
void mgmt_obs_on_redundant(mgmt_obs_t *o, int paused, uint64_t wall_ms);
void mgmt_obs_on_tunnel_info(mgmt_obs_t *o, const mqvpn_tunnel_info_t *info);

/* What a snapshot reports, from one monotonic and one wall reading taken
 * together. The uptimes are monotonic differences and never see a wall-clock
 * change. The two instants (UTC epoch ms, 0 = unset) are the wall time
 * recorded at the event, returned unchanged while it agrees with the
 * monotonic clock to within 2 s (the two samples are taken apart and
 * truncated to ms); when the wall clock was stepped they are replaced once by
 * the value the monotonic clock implies, so they move with the clock and
 * stay stable afterwards. */
typedef struct {
    uint64_t process_uptime_ms, session_uptime_ms;
    uint64_t connected_at_ms, next_retry_at_ms;
} mgmt_obs_times_t;
void mgmt_obs_times(mgmt_obs_t *o, uint64_t mono_now_ms, uint64_t wall_now_ms,
                    mgmt_obs_times_t *out);

/* mqvpn_error_t -> CMP error code; unknown and engine errors -> CMP_E_ENGINE_FAILED. */
int mgmt_error_from_mqvpn(mqvpn_error_t err);

/* Milliseconds on a clock that never steps and keeps counting through suspend
 * (CLOCK_BOOTTIME; GetTickCount64 on Windows). Origin
 * unspecified; compare only with other readings. */
uint64_t mgmt_obs_mono_ms(void);

/* UTC epoch milliseconds (the wall clock; it can step). */
uint64_t mgmt_obs_now_ms(void);

#endif /* MQVPN_MGMT_OBS_H */
