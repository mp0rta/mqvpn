// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_path_stats.h — xquic per-path metrics -> the public
 * mqvpn_path_stats_t. Shared by the server and client cores; kept out of
 * mqvpn_internal.h so platform code never pulls xquic.h in through it.
 */
#ifndef MQVPN_PATH_STATS_H
#define MQVPN_PATH_STATS_H

#include "libmqvpn.h"
#include <xquic/xquic.h>

static inline void
mqvpn_path_stats_from_metrics(mqvpn_path_stats_t *ps, const xqc_path_metrics_t *pm)
{
    ps->struct_size = sizeof(*ps);
    ps->path_id = pm->path_id;
    ps->srtt_us = pm->path_srtt;
    ps->min_rtt_us = pm->path_min_rtt;
    ps->cwnd = pm->path_cwnd;
    ps->bytes_in_flight = pm->path_bytes_in_flight;
    ps->bytes_tx = pm->path_send_bytes;
    ps->bytes_rx = pm->path_recv_bytes;
    ps->pkt_sent = pm->path_pkt_send_count;
    ps->pkt_recv = pm->path_pkt_recv_count;
    ps->pkt_lost = pm->path_lost_count;
    ps->state = pm->path_state;
}

#endif /* MQVPN_PATH_STATS_H */
