// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "mgmt_obs.h"
#include "cmp_error.h"
#include "mgmt_dispatch.h"
#include "mgmt_events.h"
#include "mgmt_provider.h"

#include <stddef.h>
#include <stdio.h>

#ifdef _WIN32
#  include <windows.h>
#else
#  include <sys/time.h>
#  include <time.h>
#endif

/* Build the data object in a small temporary document, emit, free. Any
 * allocation failure drops the event: the session must not notice. */
static void
emit_with(mgmt_obs_t *o, uint64_t wall_ms, mgmt_severity_t sev, const char *type,
          const char *msg, yyjson_mut_doc *d, yyjson_mut_val *data)
{
    if (d && data) mgmt_events_emit(o->events, wall_ms, sev, type, msg, d, data);
    yyjson_mut_doc_free(d);
}

static bool
add_last_error(mgmt_obs_t *o, yyjson_mut_doc *d, yyjson_mut_val *data)
{
    if (o->s.last_error_code == 0) return yyjson_mut_obj_add_null(d, data, "last_error");
    yyjson_mut_val *e = yyjson_mut_obj_add_obj(d, data, "last_error");
    return e && yyjson_mut_obj_add_sint(d, e, "code", o->s.last_error_code) &&
           mgmt_add_str(d, e, "message", o->s.last_error_msg);
}

static void
emit_state(mgmt_obs_t *o, mqvpn_client_state_t old_s, mqvpn_client_state_t new_s,
           uint64_t wall_ms)
{
    const char *name = mgmt_session_state_name(new_s);
    const char *prev = mgmt_session_state_name(old_s);
    if (!o->events || !name || !prev) return;
    int with_err = new_s == MQVPN_STATE_RECONNECTING || new_s == MQVPN_STATE_CLOSED;
    mgmt_severity_t sev = new_s == MQVPN_STATE_RECONNECTING ? MGMT_SEV_WARNING
                          : new_s == MQVPN_STATE_CLOSED && o->s.last_error_code
                              ? MGMT_SEV_ERROR
                              : MGMT_SEV_INFO;
    char type[MGMT_EVENT_TYPE_MAX], msg[MGMT_EVENT_MSG_MAX];
    snprintf(type, sizeof(type), "session.%s", name);
    snprintf(msg, sizeof(msg), "Session state changed to %s", name);
    yyjson_mut_doc *d = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *data = d ? yyjson_mut_obj(d) : NULL;
    if (data && !(yyjson_mut_obj_add_str(d, data, "state", name) &&
                  yyjson_mut_obj_add_str(d, data, "previous_state", prev) &&
                  (!with_err || add_last_error(o, d, data))))
        data = NULL;
    emit_with(o, wall_ms, sev, type, msg, d, data);
}

void
mgmt_obs_on_state(mgmt_obs_t *o, mqvpn_client_state_t old_s, mqvpn_client_state_t new_s,
                  uint64_t mono_ms, uint64_t wall_ms)
{
    mgmt_obs_session_t *s = &o->s;
    if (new_s == MQVPN_STATE_ESTABLISHED) {
        s->connected_mono_ms = mono_ms;
        s->connected_wall_ms = wall_ms;
        mgmt_obs_clear_error(o);
        if (s->established_once) s->reconnect_count++;
        s->established_once = 1;
    } else if (old_s == MQVPN_STATE_ESTABLISHED) {
        s->connected_mono_ms = s->connected_wall_ms = 0;
    }
    /* no tunnel while down: the server's scheduler is unknown */
    if (new_s == MQVPN_STATE_RECONNECTING || new_s == MQVPN_STATE_CLOSED)
        s->has_server_scheduler = 0;
    if (new_s != MQVPN_STATE_RECONNECTING)
        s->next_retry_mono_ms = s->next_retry_wall_ms = 0;
    /* each connection starts copying; a report left from the last one, or from
     * setting this one up, must not carry over (no event: nothing resumed) */
    if (old_s != new_s &&
        (old_s == MQVPN_STATE_ESTABLISHED || new_s == MQVPN_STATE_ESTABLISHED))
        s->redundant_paused = 0;
    emit_state(o, old_s, new_s, wall_ms);
}

int
mgmt_error_from_mqvpn(mqvpn_error_t err)
{
    switch (err) {
    case MQVPN_ERR_TLS: return CMP_E_TLS_HANDSHAKE_FAILED;
    case MQVPN_ERR_AUTH: return CMP_E_AUTH_FAILED;
    case MQVPN_ERR_TIMEOUT: return CMP_E_SERVER_UNREACHABLE;
    case MQVPN_ERR_CLOSED: return CMP_E_CONNECTION_CLOSED;
    case MQVPN_ERR_PROTOCOL: return CMP_E_PROTOCOL_UNSUPPORTED;
    default: return CMP_E_ENGINE_FAILED;
    }
}

static void
set_error(mgmt_obs_t *o, int cmp_code, const char *message)
{
    o->s.last_error_code = (int32_t)cmp_code;
    snprintf(o->s.last_error_msg, sizeof(o->s.last_error_msg), "%s", message);
}

void
mgmt_obs_on_closed(mgmt_obs_t *o, mqvpn_error_t reason)
{
    if (reason != MQVPN_OK)
        set_error(o, mgmt_error_from_mqvpn(reason), mqvpn_error_string(reason));
}

void
mgmt_obs_on_handshake_timeout(mgmt_obs_t *o, const char *message)
{
    set_error(o, CMP_E_SERVER_UNREACHABLE, message);
}

void
mgmt_obs_session_reset(mgmt_obs_t *o)
{
    o->s = (mgmt_obs_session_t){0};
}

void
mgmt_obs_set_generation(mgmt_obs_t *o, uint64_t g)
{
    o->generation = g;
    mgmt_events_set_generation(o->events, g);
}

void
mgmt_obs_clear_error(mgmt_obs_t *o)
{
    o->s.last_error_code = 0;
    o->s.last_error_msg[0] = '\0';
}

void
mgmt_obs_on_start_failed(mgmt_obs_t *o, int cmp_code, const char *message, int emit_event,
                         uint64_t wall_ms)
{
    if (o->s.last_error_code == 0) set_error(o, cmp_code, message);
    if (emit_event) emit_state(o, MQVPN_STATE_CLOSED, MQVPN_STATE_CLOSED, wall_ms);
}

void
mgmt_obs_on_reconnect_scheduled(mgmt_obs_t *o, int delay_sec, uint64_t mono_ms,
                                uint64_t wall_ms)
{
    o->s.next_retry_mono_ms = mono_ms + (uint64_t)delay_sec * 1000u;
    o->s.next_retry_wall_ms = wall_ms + (uint64_t)delay_sec * 1000u;
    if (!o->events) return;
    char ts[32];
    mgmt_fmt_utc_ms(o->s.next_retry_wall_ms, ts, sizeof(ts));
    yyjson_mut_doc *d = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *data = d ? yyjson_mut_obj(d) : NULL;
    if (data && !(yyjson_mut_obj_add_sint(d, data, "delay_seconds", delay_sec) &&
                  yyjson_mut_obj_add_str(d, data, "next_retry_at", ts)))
        data = NULL;
    emit_with(o, wall_ms, MGMT_SEV_INFO, "session.reconnect_scheduled",
              "Reconnect scheduled", d, data);
}

void
mgmt_obs_on_path_event(mgmt_obs_t *o, mqvpn_path_handle_t handle,
                       mqvpn_path_status_t status, int changed, const char *iface_utf8,
                       const mgmt_path_error_t *err, uint64_t wall_ms)
{
    const char *name = mgmt_path_state_name(status);
    if (!o->events) return;
    char type[MGMT_EVENT_TYPE_MAX], msg[MGMT_EVENT_MSG_MAX];
    snprintf(type, sizeof(type), "path.%s", name);
    /* never the reason: consumers append data.last_error.message themselves */
    if (changed)
        snprintf(msg, sizeof(msg), "Path state changed to %s", name);
    else
        snprintf(msg, sizeof(msg), "Path did not come up");
    yyjson_mut_doc *d = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *data = d ? yyjson_mut_obj(d) : NULL;
    yyjson_mut_val *le;
    if (data && !(yyjson_mut_obj_add_sint(d, data, "handle", handle) &&
                  mgmt_add_str(d, data, "interface", iface_utf8 ? iface_utf8 : "") &&
                  yyjson_mut_obj_add_str(d, data, "state", name) &&
                  (!err || !err->code ||
                   ((le = yyjson_mut_obj_add_obj(d, data, "last_error")) &&
                    yyjson_mut_obj_add_sint(d, le, "code", err->code) &&
                    mgmt_add_str(d, le, "message", err->message)))))
        data = NULL;
    emit_with(o, wall_ms,
              status == MQVPN_PATH_DEGRADED || status == MQVPN_PATH_CLOSED
                  ? MGMT_SEV_WARNING
                  : MGMT_SEV_INFO,
              type, msg, d, data);
}

void
mgmt_obs_on_redundant(mgmt_obs_t *o, int paused, uint64_t wall_ms)
{
    paused = paused != 0;
    if (o->s.redundant_paused == paused) return;
    o->s.redundant_paused = paused;
    if (paused)
        mgmt_events_emit(
            o->events, wall_ms, MGMT_SEV_WARNING, "multipath.redundant_paused",
            "Redundant copies paused: no path can carry the traffic alone", NULL, NULL);
    else
        mgmt_events_emit(o->events, wall_ms, MGMT_SEV_INFO, "multipath.redundant_resumed",
                         "Redundant copies resumed on every path", NULL, NULL);
}

void
mgmt_obs_on_tunnel_info(mgmt_obs_t *o, const mqvpn_tunnel_info_t *info)
{
    o->s.has_server_scheduler = 0;
    if (info->struct_size >= offsetof(mqvpn_tunnel_info_t, server_scheduler) +
                                 sizeof(info->server_scheduler)) {
        o->s.has_server_scheduler = info->has_server_scheduler;
        o->s.server_scheduler = info->server_scheduler;
    }
}

/* The recorded wall instant of an event, or the one the monotonic clock
 * implies when they disagree by more than the sampling noise (a step). */
static uint64_t
reconcile(uint64_t *recorded, uint64_t event_mono, uint64_t mono_now, uint64_t wall_now)
{
    if (!event_mono) return 0;
    int64_t d = (int64_t)(event_mono - mono_now); /* negative: in the past */
    uint64_t expected = d < 0 && wall_now < (uint64_t)-d ? 1 : wall_now + (uint64_t)d;
    uint64_t gap = expected > *recorded ? expected - *recorded : *recorded - expected;
    if (gap > 2000) *recorded = expected;
    return *recorded;
}

void
mgmt_obs_times(mgmt_obs_t *o, uint64_t mono_now_ms, uint64_t wall_now_ms,
               mgmt_obs_times_t *out)
{
    out->process_uptime_ms =
        mono_now_ms > o->started_mono_ms ? mono_now_ms - o->started_mono_ms : 0;
    mgmt_obs_session_t *s = &o->s;
    out->session_uptime_ms = s->connected_mono_ms && mono_now_ms > s->connected_mono_ms
                                 ? mono_now_ms - s->connected_mono_ms
                                 : 0;
    out->connected_at_ms =
        reconcile(&s->connected_wall_ms, s->connected_mono_ms, mono_now_ms, wall_now_ms);
    out->next_retry_at_ms = reconcile(&s->next_retry_wall_ms, s->next_retry_mono_ms,
                                      mono_now_ms, wall_now_ms);
}

uint64_t
mgmt_obs_mono_ms(void)
{
#ifdef _WIN32
    return GetTickCount64(); /* counts sleep and hibernate; never steps */
#else
    struct timespec ts;
#  ifdef CLOCK_BOOTTIME
    clock_gettime(CLOCK_BOOTTIME, &ts);
#  else
    clock_gettime(CLOCK_MONOTONIC, &ts);
#  endif
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
#endif
}

uint64_t
mgmt_obs_now_ms(void)
{
#ifdef _WIN32
    FILETIME ft;
    ULARGE_INTEGER u;
    GetSystemTimeAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    /* 100 ns ticks since 1601 -> ms since 1970 */
    return u.QuadPart / 10000u - 11644473600000ULL;
#else
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000u + (uint64_t)tv.tv_usec / 1000u;
#endif
}
