// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "json_stats.h"

bool
json_stats_add_hybrid(yyjson_mut_doc *d, yyjson_mut_val *o, const mqvpn_stats_t *st)
{
    return yyjson_mut_obj_add_uint(d, o, "pkts_lane_tcp", st->pkts_lane_tcp) &&
           yyjson_mut_obj_add_uint(d, o, "pkts_lane_dgram", st->pkts_lane_dgram) &&
           yyjson_mut_obj_add_uint(d, o, "pkts_lane_raw", st->pkts_lane_raw) &&
           yyjson_mut_obj_add_uint(d, o, "pkts_lane_tcp_dropped",
                                   st->pkts_lane_tcp_dropped) &&
           yyjson_mut_obj_add_uint(d, o, "tcp_flows_active", st->tcp_flows_active) &&
           yyjson_mut_obj_add_uint(d, o, "tcp_flows_total", st->tcp_flows_total) &&
           yyjson_mut_obj_add_uint(d, o, "tcp_flows_rejected", st->tcp_flows_rejected) &&
           yyjson_mut_obj_add_uint(d, o, "raw_markers_active", st->raw_markers_active);
}

bool
json_stats_add_udp_tx(yyjson_mut_doc *d, yyjson_mut_val *o, const mqvpn_stats_t *st)
{
    return yyjson_mut_obj_add_uint(d, o, "udp_tx_sends", st->udp_tx_sends) &&
           yyjson_mut_obj_add_uint(d, o, "udp_tx_datagrams", st->udp_tx_datagrams);
}
