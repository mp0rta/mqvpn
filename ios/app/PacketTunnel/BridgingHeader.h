// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_BRIDGING_H
#define MQVPN_BRIDGING_H
#include <libmqvpn.h>
#include <mqvpn_bind_posix.h>
#include "mqvpn_clock_shim.h"

// Global library log sink (src/log.h, an internal symbol of the static
// archive — like mqvpn_client_get_reorder_stats below): routes every global
// libmqvpn line to os_log. mqvpn_log_fn comes from libmqvpn.h. Set it once
// per process, before any client exists; the sink must be thread-safe (it
// runs on whichever thread logged) and must not log through mqvpn_log
// itself. It gets the message without the timestamp/level prefix or a
// trailing newline.
void mqvpn_log_set_sink(mqvpn_log_fn fn, void *user_ctx);

// Internal reorder stats API. reorder.h supplies mqvpn_reorder_stats_t + the
// percentile helpers; mqvpn_client_get_reorder_stats is internal but linkable
// from the static archive. Declared here (rather than pulling the full
// internal headers) to keep the bridged surface minimal. mqvpn_client_t stays
// opaque via libmqvpn.h.
#include "reorder.h"
int mqvpn_client_get_reorder_stats(const mqvpn_client_t *c, mqvpn_reorder_stats_t *out);

// Internal negotiation result, the same way: these two types are copied from
// src/mqvpn_internal.h (which this header does not pull in); keep them equal.
typedef enum { MQVPN_NEG_OFF = 0, MQVPN_NEG_ON = 1, MQVPN_NEG_REFUSED = 2 } mqvpn_neg_t;
typedef struct {
    int valid; /* 1 while the client state is TUNNEL_READY or ESTABLISHED */
    mqvpn_neg_t reorder;
    mqvpn_neg_t hybrid;
} mqvpn_negotiated_t;
int mqvpn_client_get_negotiated(const mqvpn_client_t *c, mqvpn_negotiated_t *out);

// Extension-side layout fingerprint (reorder_layout_shim.c).
uint64_t mqvpn_ext_reorder_layout_id(void);
// Residence-histogram bucket i (0 when out of range); reorder_layout_shim.c.
uint64_t mqvpn_shim_reorder_bucket(const mqvpn_reorder_stats_t *s, int i);

#endif
