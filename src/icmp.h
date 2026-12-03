// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_ICMP_H
#define MQVPN_ICMP_H

#include <stddef.h>
#include <stdint.h>

#include "libmqvpn.h" /* for mqvpn_tun_output_fn typedef */

/* Constants */
#define IPV4_MIN_HDR   20
#define IPV6_MIN_HDR   40
#define IPV6_MIN_MTU   1280
#define MQVPN_ICMP_TTL 64

/* Decrements the TTL (ip_ver 4) or hop limit (6) of a forwarded packet in
 * place, keeping the IPv4 header checksum valid. The caller has checked that
 * it is above 1. */
static inline void
mqvpn_ip_dec_ttl(uint8_t *pkt, uint8_t ip_ver)
{
    if (ip_ver == 4) {
        pkt[8]--;
        uint32_t sum = ((uint32_t)pkt[10] << 8 | pkt[11]) + 0x0100;
        sum = (sum & 0xFFFF) + (sum >> 16);
        pkt[10] = (sum >> 8) & 0xFF;
        pkt[11] = sum & 0xFF;
    } else {
        pkt[7]--;
    }
}

/* Uses existing mqvpn_tun_output_fn from libmqvpn.h */

/* ─────────────────────── ICMP error token bucket ──────────────────────────
 *
 * Rate limit for originated ICMP errors: RFC 4443 2.4 (f) requires one for
 * ICMPv6, and RFC 1812 4.3.2.8 leaves how limits are applied to the
 * implementation. The client and the server each keep two buckets, one for
 * Packet Too Big and one for every other kind, so a stream of packets that
 * expire or go nowhere cannot use up the tokens path MTU discovery needs. The
 * caller picks the bucket. mqvpn_ptb_bucket_t and MQVPN_PTB_RATE_LIMIT serve
 * both buckets, whichever kind of error they limit. The refill clock (now_ms,
 * monotonic milliseconds) is injected by the caller, so this header stays
 * clock-source-free.
 */

#define MQVPN_PTB_RATE_LIMIT 10 /* tokens per 1000ms window, in every bucket */

typedef struct {
    int tokens;
    int64_t refill_ms;
} mqvpn_ptb_bucket_t;

/* A full bucket: its first MQVPN_PTB_RATE_LIMIT requests are allowed,
 * whatever now_ms is at first use. */
static inline void
mqvpn_ptb_bucket_init(mqvpn_ptb_bucket_t *b)
{
    b->tokens = MQVPN_PTB_RATE_LIMIT;
    b->refill_ms = 0;
}

/* Returns 1 if an ICMP error may be sent now (and consumes a token), 0 if
 * rate-limited. 1000ms fixed window, refilled to MQVPN_PTB_RATE_LIMIT on
 * expiry. */
static inline int
mqvpn_ptb_bucket_allow(mqvpn_ptb_bucket_t *b, int64_t now_ms)
{
    if (now_ms - b->refill_ms >= 1000) {
        b->tokens = MQVPN_PTB_RATE_LIMIT;
        b->refill_ms = now_ms;
    }
    if (b->tokens > 0) {
        b->tokens--;
        return 1;
    }
    return 0;
}

/* ─────────────────────────── ICMP error origination ─────────────────────── */

typedef enum {
    MQVPN_ICMP_SENT,         /* handed to cb */
    MQVPN_ICMP_SUPPRESSED,   /* no ICMP error may be sent about orig (see below) */
    MQVPN_ICMP_RATE_LIMITED, /* allowed, but the bucket had no token */
    MQVPN_ICMP_INVALID,      /* NULL cb, bucket, src_ip or orig */
} mqvpn_icmp_result_t;

/*
 * Send an ICMPv4 error about the packet orig/orig_len, which the caller has
 * already identified as IPv4 by its version nibble. Generic (type, code, mtu):
 *   type=3,code=4,mtu=N  -> Fragmentation Needed (PTB)
 *   type=3,code=1,mtu=0  -> Host Unreachable (Dest Unreach)
 *   type=11,code=0,mtu=0 -> Time Exceeded
 * Bytes 6-7 of ICMP body: MTU for PTB (type=3,code=4), zero for others.
 * src_ip: 4-byte source IP for the ICMP response.
 * The ICMP destination IP is derived from orig[12..15] (original sender).
 *
 * Suppressed, per RFC 1122 3.2.2 and RFC 1812 4.3.2.7: orig fails the
 * RFC 1812 5.2.2 header checks, is a non-initial fragment, is an ICMP error
 * message (or ICMP too short to show its type), is addressed to a multicast
 * address, 255.255.255.255 or 0.0.0.0, or comes from a source in 0/8, 127/8,
 * multicast or Class E. A directed broadcast needs the subnet, which only
 * the caller knows.
 *
 * bucket gives up a token only for an error that is not suppressed.
 */
mqvpn_icmp_result_t mqvpn_icmp_send_v4(mqvpn_tun_output_fn cb, void *ctx,
                                       mqvpn_ptb_bucket_t *bucket, int64_t now_ms,
                                       const uint8_t *src_ip, uint8_t type, uint8_t code,
                                       uint16_t mtu, const uint8_t *orig,
                                       size_t orig_len);

/*
 * Send an ICMPv6 error about the IPv6 packet orig/orig_len. Generic
 * (type, code, mtu):
 *   type=2,code=0,mtu=N  -> Packet Too Big
 *   type=1,code=3,mtu=0  -> Address Unreachable (Dest Unreach)
 *   type=3,code=0,mtu=0  -> Time Exceeded
 * Bytes 4-7 of ICMPv6 body: MTU for PTB (type=2), zero for others.
 * src_ip6: 16-byte source IPv6 address.
 * The ICMPv6 destination is derived from orig[8..23] (original sender).
 *
 * Suppressed, per RFC 4443 2.4 (e): orig is an ICMPv6 error or Redirect
 * (or ICMPv6 whose type is not in orig), is addressed to a multicast address
 * (Packet Too Big excepted), or comes from the unspecified, loopback
 * (RFC 4291 2.5.3) or a multicast address; also a header shorter than 40
 * bytes, an extension-header chain running past orig_len or past the Payload
 * Length, and a non-first fragment whose Fragment header names ICMPv6 or an
 * extension header. The chain walked is Hop-by-Hop, Routing, Destination
 * Options, Fragment and AH; ESP and any other value end it as the upper layer.
 *
 * bucket as for mqvpn_icmp_send_v4.
 */
mqvpn_icmp_result_t mqvpn_icmp_send_v6(mqvpn_tun_output_fn cb, void *ctx,
                                       mqvpn_ptb_bucket_t *bucket, int64_t now_ms,
                                       const uint8_t *src_ip6, uint8_t type, uint8_t code,
                                       uint32_t mtu, const uint8_t *orig,
                                       size_t orig_len);

#endif /* MQVPN_ICMP_H */
