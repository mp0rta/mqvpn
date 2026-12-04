// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_JSON_STATS_H
#define MQVPN_JSON_STATS_H

/* Stats key groups shared by the server control API and the client management
 * IPC. The key order is part of the control API's wire output. false = out of
 * memory. */

#include "json_util.h"
#include "libmqvpn.h"

#include <stdbool.h>

/* pkts_lane_{tcp,dgram,raw,tcp_dropped}, tcp_flows_{active,total,rejected},
 * raw_markers_active */
bool json_stats_add_hybrid(yyjson_mut_doc *d, yyjson_mut_val *o, const mqvpn_stats_t *st);
/* udp_tx_sends, udp_tx_datagrams */
bool json_stats_add_udp_tx(yyjson_mut_doc *d, yyjson_mut_val *o, const mqvpn_stats_t *st);

#endif /* MQVPN_JSON_STATS_H */
