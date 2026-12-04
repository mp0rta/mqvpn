// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_DGRAM_CTX_H
#define MQVPN_DGRAM_CTX_H

#include <stddef.h>

#include "reorder.h"

/* New IDs are even (client-allocated, RFC 9484 Section 5) and at most
 * MQVPN_CTX_MAX, and each gets its own static assert below. */
#define MQVPN_CTX_IP      0  /* RFC 9484 §6: a full IP packet */
#define MQVPN_CTX_MAX     63 /* one varint byte; the queue rewrites the ID in place */
#define MQVPN_CTX_REORDER 2  /* [flags][seq48][IP packet] (reorder.h) */

/* Every Context ID is one varint byte, so the datagram MSS does not depend on
 * which ID a frame carries. */
_Static_assert(MQVPN_CTX_REORDER <= MQVPN_CTX_MAX,
               "Context ID must stay one varint byte");
_Static_assert(MQVPN_CTX_REORDER % 2 == 0, "client-allocated Context IDs are even");

/* Bytes the enabled datagram extensions take from the tunnel MTU: the largest
 * extension header among those on. The caller decides what "on" means. */
static inline size_t
mqvpn_dgram_ext_overhead(int reorder_on)
{
    return reorder_on ? MQVPN_REORDER_HDR_LEN : 0;
}

#endif /* MQVPN_DGRAM_CTX_H */
