// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_DGRAM_CTX_H
#define MQVPN_DGRAM_CTX_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "reorder.h"

/* New IDs are even (client-allocated, RFC 9484 Section 5) and at most
 * MQVPN_CTX_MAX, and each gets its own static assert below. */
#define MQVPN_CTX_IP      0  /* RFC 9484 §6: a full IP packet */
#define MQVPN_CTX_MAX     63 /* one varint byte; the queue rewrites the ID in place */
#define MQVPN_CTX_REORDER 2  /* [flags][seq48][IP packet] (reorder.h) */
#define MQVPN_CTX_DEDUP   4  /* [seq32][IP packet] (redundant-mode copies) */

#define MQVPN_DEDUP_HDR_LEN   4
#define MQVPN_DEDUP_HDR_NAME  "mqvpn-dedup"
#define MQVPN_DEDUP_HDR_VALUE "v1"

/* Every Context ID is one varint byte, so the datagram MSS does not depend on
 * which ID a frame carries. */
_Static_assert(MQVPN_CTX_REORDER <= MQVPN_CTX_MAX,
               "Context ID must stay one varint byte");
_Static_assert(MQVPN_CTX_REORDER % 2 == 0, "client-allocated Context IDs are even");
_Static_assert(MQVPN_CTX_DEDUP <= MQVPN_CTX_MAX, "Context ID must stay one varint byte");
_Static_assert(MQVPN_CTX_DEDUP % 2 == 0, "client-allocated Context IDs are even");

/* 1 iff (name, value) is the mqvpn-dedup advertisement: the exact lowercase
 * name and the value "v1". Both ends parse with it. */
static inline int
mqvpn_dedup_header_match(const void *name, size_t name_len, const void *value,
                         size_t value_len)
{
    const size_t n = sizeof(MQVPN_DEDUP_HDR_NAME) - 1;
    const size_t v = sizeof(MQVPN_DEDUP_HDR_VALUE) - 1;
    return name_len == n && memcmp(name, MQVPN_DEDUP_HDR_NAME, n) == 0 &&
           value_len == v && memcmp(value, MQVPN_DEDUP_HDR_VALUE, v) == 0;
}

/* The dedup header: the sequence number as 4 bytes, big-endian. */
static inline void
mqvpn_dedup_put_seq(uint8_t *p, uint32_t seq)
{
    p[0] = (uint8_t)(seq >> 24);
    p[1] = (uint8_t)(seq >> 16);
    p[2] = (uint8_t)(seq >> 8);
    p[3] = (uint8_t)seq;
}

static inline uint32_t
mqvpn_dedup_get_seq(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 |
           (uint32_t)p[3];
}

/* Bytes the enabled datagram extensions take from the tunnel MTU: the largest
 * extension header among those on. The caller decides what "on" means. */
static inline size_t
mqvpn_dgram_ext_overhead(int reorder_on, int dedup_on)
{
    size_t r = reorder_on ? MQVPN_REORDER_HDR_LEN : 0;
    size_t d = dedup_on ? MQVPN_DEDUP_HDR_LEN : 0;
    return r > d ? r : d;
}

/* A frame is [prefix (off - 1 bytes)][ctx byte][ext header (ext_len)][packet].
 * Strip: move the prefix and ctx byte forward over the ext header and set the
 * ctx byte to MQVPN_CTX_IP; *out / *out_len is the plain frame. The packet is
 * not touched. (Here, not in dgram_frame.h, so reorder_gate.h stays free of
 * xquic headers.) */
static inline void
mqvpn_dgram_strip_ext(uint8_t *frame, size_t len, size_t off, size_t ext_len,
                      uint8_t **out, size_t *out_len)
{
    memmove(frame + ext_len, frame, off);
    *out = frame + ext_len;
    *out_len = len - ext_len;
    (*out)[off - 1] = MQVPN_CTX_IP;
}

/* Undo a strip: move the prefix back and restore the ctx byte. The ext header
 * bytes are not restored; the next send writes them. */
static inline void
mqvpn_dgram_unstrip_ext(uint8_t *frame, size_t off, size_t ext_len, uint8_t ctx)
{
    memmove(frame, frame + ext_len, off);
    frame[off - 1] = ctx;
}

#endif /* MQVPN_DGRAM_CTX_H */
