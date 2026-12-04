// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "mgmt_obs.h"

#include <stddef.h>

#ifdef _WIN32
#  include <windows.h>
#else
#  include <sys/time.h>
#  include <time.h>
#endif

void
mgmt_obs_on_state(mgmt_obs_t *o, mqvpn_client_state_t old_s, mqvpn_client_state_t new_s,
                  uint64_t mono_ms, uint64_t wall_ms)
{
    if (new_s == MQVPN_STATE_ESTABLISHED) {
        o->connected_mono_ms = mono_ms;
        o->connected_wall_ms = wall_ms;
        o->last_error_code = 0;
        if (o->established_once) o->reconnect_count++;
        o->established_once = 1;
    } else if (old_s == MQVPN_STATE_ESTABLISHED) {
        o->connected_mono_ms = o->connected_wall_ms = 0;
    }
    /* no tunnel while down: the server's scheduler is unknown */
    if (new_s == MQVPN_STATE_RECONNECTING || new_s == MQVPN_STATE_CLOSED)
        o->has_server_scheduler = 0;
    if (new_s != MQVPN_STATE_RECONNECTING)
        o->next_retry_mono_ms = o->next_retry_wall_ms = 0;
}

void
mgmt_obs_on_closed(mgmt_obs_t *o, mqvpn_error_t reason)
{
    if (reason != MQVPN_OK) o->last_error_code = (int32_t)reason;
}

void
mgmt_obs_on_reconnect_scheduled(mgmt_obs_t *o, int delay_sec, uint64_t mono_ms,
                                uint64_t wall_ms)
{
    o->next_retry_mono_ms = mono_ms + (uint64_t)delay_sec * 1000u;
    o->next_retry_wall_ms = wall_ms + (uint64_t)delay_sec * 1000u;
}

void
mgmt_obs_on_tunnel_info(mgmt_obs_t *o, const mqvpn_tunnel_info_t *info)
{
    o->has_server_scheduler = 0;
    if (info->struct_size >= offsetof(mqvpn_tunnel_info_t, server_scheduler) +
                                 sizeof(info->server_scheduler)) {
        o->has_server_scheduler = info->has_server_scheduler;
        o->server_scheduler = info->server_scheduler;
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
    out->session_uptime_ms = o->connected_mono_ms && mono_now_ms > o->connected_mono_ms
                                 ? mono_now_ms - o->connected_mono_ms
                                 : 0;
    out->connected_at_ms =
        reconcile(&o->connected_wall_ms, o->connected_mono_ms, mono_now_ms, wall_now_ms);
    out->next_retry_at_ms = reconcile(&o->next_retry_wall_ms, o->next_retry_mono_ms,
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
