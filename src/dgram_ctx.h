// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_DGRAM_CTX_H
#define MQVPN_DGRAM_CTX_H

#include <stddef.h>

#include "reorder.h"

#define MQVPN_CTX_IP  0  /* RFC 9484 §6: a full IP packet */
#define MQVPN_CTX_MAX 63 /* one varint byte; the queue rewrites the ID in place */

/* Bytes the enabled datagram extensions take from the tunnel MTU: the largest
 * extension header among those on. The caller decides what "on" means. */
static inline size_t
mqvpn_dgram_ext_overhead(int reorder_on)
{
    return reorder_on ? MQVPN_REORDER_HDR_LEN : 0;
}

#endif /* MQVPN_DGRAM_CTX_H */
