// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "icmp.h"

#include <stdint.h>
#include <string.h>

/* ─── Checksum helpers ─── */

static uint16_t
ipv4_checksum(const uint8_t *hdr, size_t len)
{
    uint32_t cksum = 0;
    for (size_t i = 0; i < len; i += 2)
        cksum += ((uint32_t)hdr[i] << 8) | hdr[i + 1];
    while (cksum >> 16)
        cksum = (cksum & 0xFFFF) + (cksum >> 16);
    return ~(uint16_t)cksum;
}

static uint16_t
icmpv6_checksum(const uint8_t *src6, const uint8_t *dst6, const uint8_t *icmp,
                size_t icmpv6_len)
{
    uint32_t cksum = 0;

    /* Pseudo-header: src (16), dst (16), length (4), next-hdr=58 (4) */
    for (int i = 0; i < 16; i += 2)
        cksum += ((uint32_t)src6[i] << 8) | src6[i + 1];
    for (int i = 0; i < 16; i += 2)
        cksum += ((uint32_t)dst6[i] << 8) | dst6[i + 1];
    cksum += (uint32_t)(icmpv6_len >> 16);
    cksum += (uint32_t)(icmpv6_len & 0xFFFF);
    cksum += 58; /* next header = ICMPv6 */

    /* ICMPv6 payload */
    for (size_t i = 0; i < icmpv6_len; i += 2) {
        cksum += ((uint32_t)icmp[i] << 8);
        if (i + 1 < icmpv6_len) cksum += icmp[i + 1];
    }

    while (cksum >> 16)
        cksum = (cksum & 0xFFFF) + (cksum >> 16);
    return ~(uint16_t)cksum;
}

/* ─── May an ICMP error be sent about this packet? ─── */

/* RFC 1122 3.2.2 and RFC 1812 4.3.2.7. The link-layer broadcast and
 * multicast rules do not apply: a TUN has no link layer. */
static int
v4_error_allowed(const uint8_t *orig, size_t orig_len)
{
    /* RFC 1812 5.2.2 header checks (the caller dispatched on the version) */
    if (orig_len < IPV4_MIN_HDR) return 0;
    size_t ihl = (size_t)(orig[0] & 0x0F) * 4;
    size_t tot_len = (size_t)orig[2] << 8 | orig[3];
    if (ihl < IPV4_MIN_HDR || ihl > orig_len || tot_len < ihl) return 0;
    if (ipv4_checksum(orig, ihl) != 0) return 0;

    if ((((size_t)orig[6] << 8 | orig[7]) & 0x1FFF) != 0) return 0; /* non-initial */

    if (!mqvpn_icmp_v4_host(orig[12])) return 0; /* source names one host */

    /* Destination not multicast or a broadcast: 255.255.255.255, or 0.0.0.0,
     * which RFC 1812 4.2.3.1 treats as one when it does not drop it. */
    uint32_t dst = (uint32_t)orig[16] << 24 | (uint32_t)orig[17] << 16 |
                   (uint32_t)orig[18] << 8 | orig[19];
    if ((dst >> 28) == 0xE || dst == 0xFFFFFFFF || dst == 0) return 0;

    /* Not an ICMP error message (RFC 1122 3.2.2 lists them); queries are
     * fine. Without a type octet, it may be an error. */
    if (orig[9] == 1) {
        if (orig_len <= ihl || tot_len <= ihl) return 0;
        uint8_t t = orig[ihl];
        if (t == 3 || t == 4 || t == 5 || t == 11 || t == 12) return 0;
    }
    return 1;
}

/* RFC 4443 2.4 (e). The link-layer rules (e.4, e.5) do not apply to a TUN,
 * and no anycast source (e.6) is known here. */
static int
v6_error_allowed(const uint8_t *orig, size_t orig_len, uint8_t type)
{
    if (orig_len < IPV6_MIN_HDR) return 0;

    /* (e.6) Source names one node: not unspecified or multicast. Loopback
     * neither: the error would go off the node to a loopback destination,
     * which RFC 4291 2.5.3 forbids. */
    static const uint8_t zero15[15];
    const uint8_t *src = orig + 8;
    if (src[0] == 0xFF || (memcmp(src, zero15, 15) == 0 && src[15] <= 1)) return 0;

    /* (e.3) Not to multicast, except Packet Too Big. The other exception,
     * Parameter Problem code 2 for an unrecognized option, is not
     * originated here. */
    if (orig[24] == 0xFF && type != 2) return 0;

    /* Read no further than the packet the header declares (RFC 8200 3:
     * Payload Length counts the extension headers too), or than the bytes
     * there are if it was cut short. With Payload Length 0, a jumbogram's
     * Hop-by-Hop header (RFC 2675 3) is out of reach, like any chain that
     * cannot be read. */
    size_t end = IPV6_MIN_HDR + ((size_t)orig[4] << 8 | orig[5]);
    if (end < orig_len) orig_len = end;

    /* (e.1, e.2) Not an ICMPv6 error or Redirect. Walk the extension headers
     * RFC 8200 4 lists for a full IPv6 implementation, and the Mobility, HIP
     * and Shim6 headers, up to the upper-layer header. Any other Next Header
     * value is the upper layer: ESP, whose payload is opaque, and 253 and 254,
     * the values kept for experiments. off <= orig_len throughout, and every
     * header is at least 8 bytes, so the walk ends. */
    uint8_t nh = orig[6];
    size_t off = IPV6_MIN_HDR;
    for (;;) {
        size_t hlen;
        /* Next header in byte 0, length in byte 1 in 8-octet units after the
         * first 8: Hop-by-Hop, Routing, Destination Options (RFC 8200 4.3,
         * 4.4, 4.6), Mobility (RFC 6275 6.1.1), HIP (RFC 7401 5.1), Shim6
         * (RFC 5533 5.1). */
        if (nh == 0 || nh == 43 || nh == 60 || nh == 135 || nh == 139 || nh == 140) {
            if (orig_len - off < 2) return 0;
            hlen = ((size_t)orig[off + 1] + 1) * 8;
        } else if (nh == 51) { /* AH: length in 4-byte units, minus 2 (RFC 4302 2.2) */
            if (orig_len - off < 2) return 0;
            hlen = ((size_t)orig[off + 1] + 2) * 4;
        } else if (nh == 44) { /* Fragment */
            if (orig_len - off < 8) return 0;
            /* A non-first fragment carries data, not the headers its Next
             * Header names: walk on as if the packet ended here, so only a
             * plain upper layer (TCP, UDP, ...) may draw an error. RFC 4443
             * sets no rule for fragments otherwise. */
            if (((orig[off + 2] << 8 | orig[off + 3]) & 0xFFF8) != 0) orig_len = off + 8;
            hlen = 8;
        } else {
            break;
        }
        if (orig_len - off < hlen) return 0;
        nh = orig[off];
        off += hlen;
    }
    if (nh != 58) return 1;
    if (off == orig_len) return 0;
    return orig[off] >= 128 && orig[off] != 137; /* 137: Redirect */
}

/* ─── Public API ─── */

mqvpn_icmp_result_t
mqvpn_icmp_send_v4(mqvpn_tun_output_fn cb, void *ctx, mqvpn_ptb_bucket_t *bucket,
                   int64_t now_ms, const uint8_t *src_ip, uint8_t type, uint8_t code,
                   uint16_t mtu, const uint8_t *orig, size_t orig_len)
{
    if (!cb || !bucket || !src_ip || !orig) return MQVPN_ICMP_INVALID;
    if (!v4_error_allowed(orig, orig_len)) return MQVPN_ICMP_SUPPRESSED;

    size_t ihl = (size_t)(orig[0] & 0x0F) * 4;
    size_t icmp_data_len = ihl + 8;
    if (icmp_data_len > orig_len) icmp_data_len = orig_len;

    size_t total = IPV4_MIN_HDR + 8 + icmp_data_len;
    uint8_t pkt[128]; /* total <= 20 + 8 + 60 + 8: IHL is 4 bits */
    if (!mqvpn_ptb_bucket_allow(bucket, now_ms)) return MQVPN_ICMP_RATE_LIMITED;

    memset(pkt, 0, total);

    /* IPv4 header */
    pkt[0] = 0x45;
    pkt[1] = 0xC0;
    pkt[2] = (total >> 8) & 0xFF;
    pkt[3] = total & 0xFF;
    pkt[8] = MQVPN_ICMP_TTL;
    pkt[9] = 1; /* protocol = ICMP */
    memcpy(pkt + 12, src_ip, 4);
    memcpy(pkt + 16, orig + 12, 4);

    uint16_t ip_ck = ipv4_checksum(pkt, IPV4_MIN_HDR);
    pkt[10] = ip_ck >> 8;
    pkt[11] = ip_ck & 0xFF;

    /* ICMP header + data */
    uint8_t *icmp = pkt + IPV4_MIN_HDR;
    icmp[0] = type;
    icmp[1] = code;
    /* bytes 4-5 unused (zero); bytes 6-7 = MTU for PTB, zero otherwise */
    icmp[6] = mtu >> 8;
    icmp[7] = mtu & 0xFF;
    memcpy(icmp + 8, orig, icmp_data_len);

    size_t icmp_total = 8 + icmp_data_len;
    uint32_t cksum = 0;
    for (size_t i = 0; i < icmp_total; i += 2) {
        cksum += ((uint32_t)icmp[i] << 8);
        if (i + 1 < icmp_total) cksum += icmp[i + 1];
    }
    while (cksum >> 16)
        cksum = (cksum & 0xFFFF) + (cksum >> 16);
    uint16_t ic = ~(uint16_t)cksum;
    icmp[2] = ic >> 8;
    icmp[3] = ic & 0xFF;

    cb(pkt, total, ctx);
    return MQVPN_ICMP_SENT;
}

mqvpn_icmp_result_t
mqvpn_icmp_send_v6(mqvpn_tun_output_fn cb, void *ctx, mqvpn_ptb_bucket_t *bucket,
                   int64_t now_ms, const uint8_t *src_ip6, uint8_t type, uint8_t code,
                   uint32_t mtu, const uint8_t *orig, size_t orig_len)
{
    if (!cb || !bucket || !src_ip6 || !orig) return MQVPN_ICMP_INVALID;
    if (!v6_error_allowed(orig, orig_len, type)) return MQVPN_ICMP_SUPPRESSED;
    if (!mqvpn_ptb_bucket_allow(bucket, now_ms)) return MQVPN_ICMP_RATE_LIMITED;

    size_t icmpv6_data_len = orig_len;
    if (IPV6_MIN_HDR + 8 + icmpv6_data_len > IPV6_MIN_MTU)
        icmpv6_data_len = IPV6_MIN_MTU - IPV6_MIN_HDR - 8;

    size_t icmpv6_len = 8 + icmpv6_data_len;
    size_t total = IPV6_MIN_HDR + icmpv6_len;

    uint8_t pkt[IPV6_MIN_MTU];
    memset(pkt, 0, total);

    /* IPv6 header */
    pkt[0] = 0x60;
    pkt[4] = (icmpv6_len >> 8) & 0xFF;
    pkt[5] = icmpv6_len & 0xFF;
    pkt[6] = 58; /* next header = ICMPv6 */
    pkt[7] = MQVPN_ICMP_TTL;
    memcpy(pkt + 8, src_ip6, 16);
    memcpy(pkt + 24, orig + 8, 16);

    /* ICMPv6 header + data */
    uint8_t *icmp = pkt + IPV6_MIN_HDR;
    icmp[0] = type;
    icmp[1] = code;
    /* bytes 4-7 = MTU for PTB (type=2), zero for others */
    icmp[4] = (mtu >> 24) & 0xFF;
    icmp[5] = (mtu >> 16) & 0xFF;
    icmp[6] = (mtu >> 8) & 0xFF;
    icmp[7] = mtu & 0xFF;
    memcpy(icmp + 8, orig, icmpv6_data_len);

    uint16_t ic = icmpv6_checksum(pkt + 8, pkt + 24, icmp, icmpv6_len);
    icmp[2] = ic >> 8;
    icmp[3] = ic & 0xFF;

    cb(pkt, total, ctx);
    return MQVPN_ICMP_SENT;
}
