// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "mgmt_provider_common.h"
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
