// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "mgmt_provider_common.h"
#include "cmp_error.h"
#include "mqvpn_internal.h"
#include "mqvpn_sched_names.h"

#include <stdio.h>
#include <string.h>

int
mgmt_prov_client_state(mqvpn_client_t *client, mqvpn_client_state_t *out)
{
    if (!client) return MGMT_PROV_UNAVAILABLE;
    *out = mqvpn_client_get_state(client);
    return MGMT_PROV_OK;
}

int
mgmt_prov_stats(mqvpn_client_t *client, mqvpn_stats_t *out)
{
    if (!client) return MGMT_PROV_UNAVAILABLE;
    return mqvpn_client_get_stats(client, out) == MQVPN_OK ? MGMT_PROV_OK
                                                           : MGMT_PROV_UNAVAILABLE;
}

int
mgmt_prov_paths(mqvpn_client_t *client, mqvpn_path_info_t *out, int max, int *n)
{
    if (!client) return MGMT_PROV_UNAVAILABLE;
    return mqvpn_client_get_paths(client, out, max, n) == MQVPN_OK
               ? MGMT_PROV_OK
               : MGMT_PROV_UNAVAILABLE;
}

int
mgmt_prov_path_stats(mqvpn_client_t *client, mqvpn_client_path_stats_t *out,
                     size_t stride, int max, int *n)
{
    if (!client) return MGMT_PROV_UNAVAILABLE;
    return mqvpn_client_get_path_stats(client, out, stride, max, n) == MQVPN_OK
               ? MGMT_PROV_OK
               : MGMT_PROV_UNAVAILABLE;
}

int
mgmt_prov_reorder_stats(mqvpn_client_t *client, mgmt_reorder_stats_t *out)
{
    mqvpn_reorder_stats_t rs;
    if (!client) return MGMT_PROV_UNAVAILABLE;
    if (mqvpn_client_get_reorder_stats(client, &rs) < 0) return MGMT_PROV_UNAVAILABLE;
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
    memcpy(out->residence_bucket, rs.residence_bucket, sizeof(out->residence_bucket));
    return MGMT_PROV_OK;
}

/* {a path's message, the session message of a handshake that timed out on it} */
#define PATH_MSG(m) m, "handshake timed out: " m
static const char *const k_unusable[][2] = {
    {PATH_MSG("could not send on this interface")},
    {PATH_MSG("interface is down")},
    {PATH_MSG("interface lost its link")},
    {PATH_MSG("interface lost its address")},
    {PATH_MSG("interface was removed")},
    {PATH_MSG("interface is not usable")},
};
#undef PATH_MSG

/* The k_unusable row of a SEND or DROPPED cause. */
static const char *const *
unusable_msgs(mqvpn_path_fail_t fail, mqvpn_platform_reason_t reason)
{
    if (fail == MQVPN_PATH_FAIL_SEND) return k_unusable[0];
    switch (reason) {
    case MQVPN_PLATFORM_REASON_ADMIN_DOWN: return k_unusable[1];
    case MQVPN_PLATFORM_REASON_CARRIER_LOST: return k_unusable[2];
    case MQVPN_PLATFORM_REASON_ADDR_REMOVED: return k_unusable[3];
    case MQVPN_PLATFORM_REASON_RTM_DELLINK: return k_unusable[4];
    default: return k_unusable[5];
    }
}

void
mgmt_prov_path_error_from(mqvpn_path_fail_t fail, mqvpn_platform_reason_t reason,
                          mgmt_path_error_t *out)
{
    const char *msg = "";
    out->code = 0;
    switch (fail) {
    case MQVPN_PATH_FAIL_NONE: break;
    case MQVPN_PATH_FAIL_NO_ANSWER:
        out->code = CMP_E_SERVER_UNREACHABLE;
        msg = "no answer from the server on this path";
        break;
    case MQVPN_PATH_FAIL_SEND:
    case MQVPN_PATH_FAIL_DROPPED:
        out->code = CMP_E_PATH_UNUSABLE;
        msg = unusable_msgs(fail, reason)[0];
        break;
    }
    snprintf(out->message, sizeof(out->message), "%s", msg);
}

const char *
mgmt_prov_timeout_text(mqvpn_path_fail_t fail, mqvpn_platform_reason_t reason)
{
    switch (fail) {
    case MQVPN_PATH_FAIL_SEND:
    case MQVPN_PATH_FAIL_DROPPED: return unusable_msgs(fail, reason)[1];
    case MQVPN_PATH_FAIL_NONE:
    case MQVPN_PATH_FAIL_NO_ANSWER: break;
    }
    return "handshake timed out: no answer from the server";
}

void
mgmt_prov_path_error(const mqvpn_client_t *client, mqvpn_path_handle_t h,
                     mgmt_path_error_t *out)
{
    mqvpn_path_fail_t fail = MQVPN_PATH_FAIL_NONE;
    mqvpn_platform_reason_t reason = MQVPN_PLATFORM_REASON_UNKNOWN;
    mqvpn_path_status_t st;
    mqvpn_client_get_path_fail(client, h, &fail, &reason, &st); /* -1: none */
    mgmt_prov_path_error_from(fail, reason, out);
}

int
mgmt_prov_fail_reported(mqvpn_path_fail_t fail, int setup_failed)
{
    if (setup_failed) return 0;
    switch (fail) {
    case MQVPN_PATH_FAIL_NO_ANSWER:
    case MQVPN_PATH_FAIL_SEND: return 1;
    case MQVPN_PATH_FAIL_NONE:
    case MQVPN_PATH_FAIL_DROPPED: break;
    }
    return 0;
}

int
mgmt_prov_path_attempt_failed(const mqvpn_client_t *client, mqvpn_path_handle_t h,
                              int setup_failed, mqvpn_path_status_t *st)
{
    mqvpn_path_fail_t fail;
    mqvpn_platform_reason_t reason;
    return mqvpn_client_get_path_fail(client, h, &fail, &reason, st) == 0 &&
           mgmt_prov_fail_reported(fail, setup_failed);
}

void
mgmt_prov_record_path_event(mgmt_obs_t *obs, const mqvpn_client_t *client,
                            mqvpn_path_handle_t h, mqvpn_path_status_t status,
                            int changed, const char *iface_utf8)
{
    if (!obs->events) return;
    mgmt_path_error_t err;
    mgmt_prov_path_error(client, h, &err);
    mgmt_obs_on_path_event(obs, h, status, changed, iface_utf8, &err, mgmt_obs_now_ms());
}

const char *
mgmt_prov_timeout_message(const mqvpn_client_t *client)
{
    mqvpn_path_handle_t h = -1;
    if (!mqvpn_client_handshake_timed_out(client, &h)) return NULL;
    mqvpn_path_fail_t fail = MQVPN_PATH_FAIL_NONE;
    mqvpn_platform_reason_t reason = MQVPN_PLATFORM_REASON_UNKNOWN;
    mqvpn_path_status_t st;
    mqvpn_client_get_path_fail(client, h, &fail, &reason, &st); /* -1: no answer */
    return mgmt_prov_timeout_text(fail, reason);
}

void
mgmt_prov_fill_session(mgmt_snapshot_t *out, mgmt_obs_t *obs,
                       const mqvpn_client_cfg_t *cfg, uint64_t mono_ms, uint64_t wall_ms)
{
    mgmt_obs_times_t times;
    out->now_ms = wall_ms;
    mgmt_obs_times(obs, mono_ms, wall_ms, &times);
    out->process_uptime_ms = times.process_uptime_ms;
    out->session_uptime_ms = times.session_uptime_ms;
    out->connected_at_ms = times.connected_at_ms;
    out->reconnect_count = obs->s.reconnect_count;
    out->session_generation = obs->generation;
    out->last_error_code = obs->s.last_error_code;
    snprintf(out->last_error, sizeof(out->last_error), "%s", obs->s.last_error_msg);
    out->next_retry_at_ms = times.next_retry_at_ms;

    snprintf(out->scheduler_requested, sizeof(out->scheduler_requested), "%s",
             mqvpn_sched_to_name((mqvpn_scheduler_t)cfg->scheduler));
    if (obs->s.has_server_scheduler)
        snprintf(out->scheduler_applied, sizeof(out->scheduler_applied), "%s",
                 mqvpn_sched_to_name((mqvpn_scheduler_t)obs->s.server_scheduler));
    snprintf(out->congestion_control, sizeof(out->congestion_control), "%s",
             mqvpn_cc_to_name((mqvpn_cc_t)cfg->cc));

    if (cfg->redundant)
        mgmt_prov_set_flag(&out->redundant_paused, obs->s.redundant_paused);
    else
        out->redundant_paused.state = MGMT_FIELD_UNAVAILABLE;

    snprintf(out->server_host, sizeof(out->server_host), "%s", cfg->server_addr);
    out->server_port = cfg->server_port;
}

void
mgmt_prov_set_flag(mgmt_bool_field_t *f, int v)
{
    f->state = MGMT_FIELD_SET;
    f->value = v != 0;
}

const char *
mgmt_prov_neg_name(int valid, mqvpn_neg_t v)
{
    if (!valid) return "";
    switch (v) {
    case MQVPN_NEG_ON: return "on";
    case MQVPN_NEG_REFUSED: return "refused";
    default: return "off";
    }
}

void
mgmt_prov_fill_negotiated(mqvpn_client_t *client, mgmt_snapshot_t *out)
{
    mqvpn_negotiated_t n;
    if (mqvpn_client_get_negotiated(client, &n) < 0) return; /* no client */
    snprintf(out->negotiated_reorder, sizeof(out->negotiated_reorder), "%s",
             mgmt_prov_neg_name(n.valid, n.reorder));
    snprintf(out->negotiated_hybrid, sizeof(out->negotiated_hybrid), "%s",
             mgmt_prov_neg_name(n.valid, n.hybrid));
}
