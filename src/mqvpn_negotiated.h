// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_NEGOTIATED_H
#define MQVPN_NEGOTIATED_H

/* Types of mqvpn_client_get_negotiated (mqvpn_internal.h). Standalone so the
 * iOS bridging header includes the one definition instead of a copy.
 *
 * Whether reorder and the TCP lane (hybrid) are in effect on the current
 * connection. OFF: not asked for (hybrid: no lane on this connection, always in
 * a build without the lane). REFUSED: reorder — the deciding 200 did not echo
 * mqvpn-reorder; hybrid — a TCP-lane request was answered 501 (hybrid has no
 * negotiation, so ON means no refusal so far). */
typedef enum { MQVPN_NEG_OFF = 0, MQVPN_NEG_ON = 1, MQVPN_NEG_REFUSED = 2 } mqvpn_neg_t;
typedef struct {
    int valid; /* 1 while the client state is TUNNEL_READY or ESTABLISHED */
    mqvpn_neg_t reorder;
    mqvpn_neg_t hybrid;
} mqvpn_negotiated_t;

#endif
