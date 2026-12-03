// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_icmp.c — mqvpn_icmp_send_v4 / _v6 packet-builder unit tests, and the
 * forwarding TTL decrement mqvpn_ip_dec_ttl (icmp.h).
 *
 * icmp.c is pure logic: it formats an ICMP(v6) error into a stack buffer and
 * hands it to a callback — no sockets, no I/O — so it is fully unit-testable.
 * These tests pin (1) the IP/ICMP header field layout, (2) the RFC-mandated
 * quote-length + min-MTU truncation, (3) the guard conditions that must drop
 * the packet, (4) checksum correctness (recomputed independently: a valid
 * checksum folds back to 0 over the covered bytes), (5) which offending
 * packets may draw an ICMP error at all, malformed ones included, and (6) that
 * only those take a token from the rate limiter.
 *
 * Uses an always-active CHECK (not assert()) so a Release / -DNDEBUG build
 * cannot silently no-op the assertions.
 */

#include "icmp.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failed = 0;

#define CHECK(cond)                                                         \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            g_failed++;                                                     \
        }                                                                   \
    } while (0)

/* ── Capture callback (matches mqvpn_tun_output_fn) ── */

static struct {
    int called;
    uint8_t buf[2048];
    size_t len;
} g_cap;

static void
capture(const uint8_t *pkt, size_t len, void *ctx)
{
    (void)ctx;
    g_cap.called++;
    g_cap.len = len;
    if (len <= sizeof(g_cap.buf)) memcpy(g_cap.buf, pkt, len);
}

static void
reset_cap(void)
{
    memset(&g_cap, 0, sizeof(g_cap));
}

/* ── Independent checksum recomputations ──
 * ref_inet_fold matches the ICMP-body folding in mqvpn_icmp_send_v4 (its
 * `if (i+1<len)` odd-byte guard) and, for the even-length IPv4 header verified here,
 * yields the same value as ipv4_checksum(). ref_icmpv6_cksum is a line-for-line
 * mirror of icmpv6_checksum(). A valid checksum folds back to 0 over its bytes. */

static uint16_t
ref_inet_fold(const uint8_t *p, size_t len)
{
    uint32_t s = 0;
    for (size_t i = 0; i < len; i += 2) {
        s += ((uint32_t)p[i] << 8);
        if (i + 1 < len) s += p[i + 1];
    }
    while (s >> 16)
        s = (s & 0xFFFF) + (s >> 16);
    return ~(uint16_t)s;
}

static uint16_t
ref_icmpv6_cksum(const uint8_t *src6, const uint8_t *dst6, const uint8_t *icmp,
                 size_t icmpv6_len)
{
    uint32_t s = 0;
    for (int i = 0; i < 16; i += 2)
        s += ((uint32_t)src6[i] << 8) | src6[i + 1];
    for (int i = 0; i < 16; i += 2)
        s += ((uint32_t)dst6[i] << 8) | dst6[i + 1];
    s += (uint32_t)(icmpv6_len >> 16);
    s += (uint32_t)(icmpv6_len & 0xFFFF);
    s += 58;
    for (size_t i = 0; i < icmpv6_len; i += 2) {
        s += ((uint32_t)icmp[i] << 8);
        if (i + 1 < icmpv6_len) s += icmp[i + 1];
    }
    while (s >> 16)
        s = (s & 0xFFFF) + (s >> 16);
    return ~(uint16_t)s;
}

/* ── Offending packets that may draw an ICMP error ── */

static void
v4_csum(uint8_t *p)
{
    size_t ihl = (size_t)(p[0] & 0x0F) * 4;
    p[10] = p[11] = 0;
    uint16_t ck = ref_inet_fold(p, ihl);
    p[10] = (uint8_t)(ck >> 8);
    p[11] = (uint8_t)ck;
}

/* UDP datagram 10.0.0.9 -> 192.0.2.1 with TTL 1 and a valid header. */
static void
v4_pkt(uint8_t *p, size_t len)
{
    memset(p, 0, len);
    p[0] = 0x45;
    p[2] = (uint8_t)(len >> 8);
    p[3] = (uint8_t)len;
    p[8] = 1;
    p[9] = 17;
    p[12] = 10;
    p[15] = 9;
    p[16] = 192;
    p[18] = 2;
    p[19] = 1;
    v4_csum(p);
}

/* UDP datagram fd00::9 -> 2001:db8::1 with hop limit 1. */
static void
v6_pkt(uint8_t *p, size_t len)
{
    memset(p, 0, len);
    p[0] = 0x60;
    p[4] = (uint8_t)((len - 40) >> 8);
    p[5] = (uint8_t)(len - 40);
    p[6] = 17;
    p[7] = 1;
    p[8] = 0xFD;
    p[23] = 9;
    p[24] = 0x20;
    p[25] = 0x01;
    p[26] = 0x0D;
    p[27] = 0xB8;
    p[39] = 1;
}

/* A full bucket, for tests that are not about the rate limit. */
static mqvpn_ptb_bucket_t *
fresh_bucket(void)
{
    static mqvpn_ptb_bucket_t b;
    mqvpn_ptb_bucket_init(&b);
    return &b;
}

/* Copy of exactly len bytes on the heap, so ASan reports any read past len. */
static uint8_t *
exact_copy(const uint8_t *p, size_t len)
{
    uint8_t *c = malloc(len);
    if (len) {
        if (!c) abort();
        memcpy(c, p, len);
    }
    return c;
}

/* How many packets the builder emits about the first len bytes of orig. */
static int
v4_sent(const uint8_t *orig, size_t len, uint8_t type, uint8_t code)
{
    uint8_t *exact = exact_copy(orig, len);
    reset_cap();
    mqvpn_icmp_send_v4(capture, NULL, fresh_bucket(), 0, (const uint8_t[]){10, 0, 0, 1},
                       type, code, type == 3 && code == 4 ? 1400 : 0, exact, len);
    free(exact);
    return g_cap.called;
}

static int
v6_sent(const uint8_t *orig, size_t len, uint8_t type, uint8_t code)
{
    uint8_t *exact = exact_copy(orig, len);
    reset_cap();
    mqvpn_icmp_send_v6(capture, NULL, fresh_bucket(), 0,
                       (const uint8_t[16]){0xFD, [15] = 1}, type, code,
                       type == 2 ? 1280 : 0, exact, len);
    free(exact);
    return g_cap.called;
}

/* ── IPv4 ── */

static void
test_v4_ptb_layout_and_checksums(void)
{
    reset_cap();
    /* 20-byte IPv4 header, IHL=5, original sender 10.0.0.9. */
    uint8_t orig[20];
    v4_pkt(orig, sizeof(orig));
    const uint8_t src_ip[4] = {10, 0, 0, 1};

    mqvpn_icmp_send_v4(capture, NULL, fresh_bucket(), 0, src_ip, 3, 4, 1400, orig,
                       sizeof(orig));

    CHECK(g_cap.called == 1);
    /* icmp_data_len = min(ihl+8, orig_len) = min(28,20) = 20; total = 20+8+20 */
    CHECK(g_cap.len == 48);

    const uint8_t *pkt = g_cap.buf;
    CHECK(pkt[0] == 0x45);                      /* version/IHL */
    CHECK(((pkt[2] << 8) | pkt[3]) == 48);      /* total length field */
    CHECK(pkt[8] == 64);                        /* TTL = MQVPN_ICMP_TTL */
    CHECK(pkt[9] == 1);                         /* protocol = ICMP */
    CHECK(memcmp(pkt + 12, src_ip, 4) == 0);    /* source = our src_ip */
    CHECK(memcmp(pkt + 16, orig + 12, 4) == 0); /* dest = original sender */

    const uint8_t *icmp = pkt + 20;
    CHECK(icmp[0] == 3);                       /* type */
    CHECK(icmp[1] == 4);                       /* code */
    CHECK(((icmp[6] << 8) | icmp[7]) == 1400); /* next-hop MTU */

    /* Header checksum valid -> folds to 0 over the 20-byte header. */
    CHECK(ref_inet_fold(pkt, 20) == 0);
    /* ICMP checksum valid -> folds to 0 over the 8+20 ICMP bytes. */
    CHECK(ref_inet_fold(icmp, 8 + 20) == 0);
}

static void
test_v4_time_exceeded_zero_mtu(void)
{
    reset_cap();
    uint8_t orig[20];
    v4_pkt(orig, sizeof(orig));
    const uint8_t src_ip[4] = {192, 168, 1, 1};

    mqvpn_icmp_send_v4(capture, NULL, fresh_bucket(), 0, src_ip, 11, 0, 0, orig,
                       sizeof(orig));

    CHECK(g_cap.called == 1);
    const uint8_t *icmp = g_cap.buf + 20;
    CHECK(icmp[0] == 11);
    CHECK(icmp[1] == 0);
    CHECK(icmp[6] == 0 && icmp[7] == 0); /* MTU bytes zero for non-PTB */
    CHECK(ref_inet_fold(g_cap.buf, 20) == 0);
}

static void
test_v4_quote_len_caps_at_ihl_plus_8(void)
{
    reset_cap();
    /* 60-byte original, IHL=5 -> quote = ihl+8 = 28 (not the whole 60). */
    uint8_t orig[60];
    v4_pkt(orig, sizeof(orig));

    mqvpn_icmp_send_v4(capture, NULL, fresh_bucket(), 0, (const uint8_t[]){1, 2, 3, 4}, 3,
                       4, 1400, orig, sizeof(orig));

    CHECK(g_cap.called == 1);
    CHECK(g_cap.len == 20 + 8 + 28); /* = 56 */
}

static void
test_v4_guards(void)
{
    uint8_t orig[24];
    v4_pkt(orig, 20);
    const uint8_t src_ip[4] = {1, 1, 1, 1};

    /* NULL callback, bucket, source or orig -> INVALID, no output. */
    reset_cap();
    CHECK(mqvpn_icmp_send_v4(NULL, NULL, fresh_bucket(), 0, src_ip, 3, 4, 1400, orig,
                             20) == MQVPN_ICMP_INVALID);
    CHECK(mqvpn_icmp_send_v4(capture, NULL, NULL, 0, src_ip, 3, 4, 1400, orig, 20) ==
          MQVPN_ICMP_INVALID);
    CHECK(mqvpn_icmp_send_v4(capture, NULL, fresh_bucket(), 0, NULL, 3, 4, 1400, orig,
                             20) == MQVPN_ICMP_INVALID);
    CHECK(mqvpn_icmp_send_v4(capture, NULL, fresh_bucket(), 0, src_ip, 3, 4, 1400, NULL,
                             20) == MQVPN_ICMP_INVALID);
    CHECK(g_cap.called == 0);

    /* A valid header cut below 20 bytes: only the length guard refuses it
     * (below 4 bytes even the total length is missing). */
    CHECK(v4_sent(orig, 20, 3, 4) == 1);
    CHECK(v4_sent(orig, 10, 3, 4) == 0);
    CHECK(v4_sent(orig, 3, 3, 4) == 0);
    CHECK(v4_sent(orig, 0, 3, 4) == 0);

    /* IHL 6 (24 bytes), total length and checksum valid, cut to 20: only the
     * IHL-within-length guard refuses it. */
    v4_pkt(orig, sizeof(orig));
    orig[0] = 0x46;
    v4_csum(orig);
    CHECK(v4_sent(orig, 24, 3, 4) == 1);
    CHECK(v4_sent(orig, 20, 3, 4) == 0);
}

/* ── IPv6 ── */

static void
test_v6_ptb_layout_and_checksum(void)
{
    reset_cap();
    /* 40-byte IPv6 header; original sender in orig[8..23]. */
    uint8_t orig[40];
    memset(orig, 0, sizeof(orig));
    orig[0] = 0x60;
    orig[6] = 17; /* UDP */
    for (int i = 0; i < 16; i++)
        orig[8 + i] = (uint8_t)(0xA0 + i); /* original source addr */
    uint8_t src6[16];
    for (int i = 0; i < 16; i++)
        src6[i] = (uint8_t)(0x10 + i);

    mqvpn_icmp_send_v6(capture, NULL, fresh_bucket(), 0, src6, 2, 0, 1400, orig,
                       sizeof(orig));

    CHECK(g_cap.called == 1);
    /* icmpv6_len = 8 + 40 = 48; total = 40 + 48 = 88 (well under 1280). */
    CHECK(g_cap.len == 88);

    const uint8_t *pkt = g_cap.buf;
    CHECK(pkt[0] == 0x60);                      /* version */
    CHECK(pkt[6] == 58);                        /* next header = ICMPv6 */
    CHECK(pkt[7] == 64);                        /* hop limit */
    CHECK(memcmp(pkt + 8, src6, 16) == 0);      /* source = our src6 */
    CHECK(memcmp(pkt + 24, orig + 8, 16) == 0); /* dest = original sender */

    const uint8_t *icmp = pkt + 40;
    CHECK(icmp[0] == 2); /* type = Packet Too Big */
    CHECK(icmp[1] == 0); /* code */
    /* 32-bit MTU field (bytes 4..7). */
    CHECK(((uint32_t)icmp[4] << 24 | (uint32_t)icmp[5] << 16 | (uint32_t)icmp[6] << 8 |
           icmp[7]) == 1400);

    /* ICMPv6 checksum valid -> folds to 0 over pseudo-header + payload. */
    CHECK(ref_icmpv6_cksum(pkt + 8, pkt + 24, icmp, 48) == 0);
}

static void
test_v6_truncates_to_min_mtu(void)
{
    reset_cap();
    /* Oversized original forces the quote down so the whole packet fits the
     * 1280-byte IPv6 minimum MTU: total = 40 + 8 + (1280-48) = 1280. */
    uint8_t orig[2000];
    v6_pkt(orig, sizeof(orig));

    mqvpn_icmp_send_v6(capture, NULL, fresh_bucket(), 0, (const uint8_t[16]){0}, 2, 0,
                       1400, orig, sizeof(orig));

    CHECK(g_cap.called == 1);
    CHECK(g_cap.len == 1280);
}

static void
test_v6_guards(void)
{
    uint8_t orig[40];
    v6_pkt(orig, sizeof(orig));
    uint8_t src6[16] = {0};

    reset_cap();
    CHECK(mqvpn_icmp_send_v6(NULL, NULL, fresh_bucket(), 0, src6, 2, 0, 1400, orig, 40) ==
          MQVPN_ICMP_INVALID);
    CHECK(mqvpn_icmp_send_v6(capture, NULL, NULL, 0, src6, 2, 0, 1400, orig, 40) ==
          MQVPN_ICMP_INVALID);
    CHECK(mqvpn_icmp_send_v6(capture, NULL, fresh_bucket(), 0, NULL, 2, 0, 1400, orig,
                             40) == MQVPN_ICMP_INVALID);
    CHECK(mqvpn_icmp_send_v6(capture, NULL, fresh_bucket(), 0, src6, 2, 0, 1400, NULL,
                             40) == MQVPN_ICMP_INVALID);
    CHECK(g_cap.called == 0);

    /* A valid header cut below 40 bytes: only the length guard refuses it. */
    CHECK(v6_sent(orig, 40, 2, 0) == 1);
    CHECK(v6_sent(orig, 39, 2, 0) == 0);
    CHECK(v6_sent(orig, 30, 2, 0) == 0);
    CHECK(v6_sent(orig, 0, 2, 0) == 0);
}

/* ── Which packets may draw an ICMP error ──
 * IPv4: RFC 1122 3.2.2 and RFC 1812 4.3.2.7 (with the 5.2.2 header checks).
 * IPv6: RFC 4443 2.4 (e), RFC 4291 2.5.3 for a loopback source, and the
 * RFC 8200 4 extension-header chain to find the upper-layer header. */

static void
v4_addr(uint8_t *p, int off, uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
    p[off] = a;
    p[off + 1] = b;
    p[off + 2] = c;
    p[off + 3] = d;
    v4_csum(p);
}

static void
test_v4_eligibility(void)
{
    uint8_t p[64];

    v4_pkt(p, sizeof(p));
    CHECK(v4_sent(p, sizeof(p), 11, 0) == 1);
    CHECK(v4_sent(p, sizeof(p), 3, 4) == 1);
    CHECK(v4_sent(p, sizeof(p), 3, 1) == 1);

    /* Non-initial fragment, whichever of the 13 offset bits are set, with or
     * without MF: none. The first fragment (MF, offset 0) may. */
    const uint16_t offsets[] = {1, 0xB9, 0x100, 0x1000, 0x1FFF};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
        for (uint8_t mf = 0; mf <= 0x20; mf += 0x20) {
            v4_pkt(p, sizeof(p));
            p[6] = (uint8_t)(mf | offsets[i] >> 8);
            p[7] = (uint8_t)offsets[i];
            v4_csum(p);
            CHECK(v4_sent(p, sizeof(p), 11, 0) == 0);
            CHECK(v4_sent(p, sizeof(p), 3, 4) == 0);
        }
    }
    v4_pkt(p, sizeof(p));
    p[6] = 0x20; /* MF, offset 0 */
    v4_csum(p);
    CHECK(v4_sent(p, sizeof(p), 11, 0) == 1);
    p[6] = 0x40; /* DF only */
    v4_csum(p);
    CHECK(v4_sent(p, sizeof(p), 3, 4) == 1);

    /* Destination multicast, limited broadcast, or 0.0.0.0 (RFC 1812
     * 4.2.3.1 treats it as a broadcast when it is not discarded). */
    const uint8_t bad_dst[][4] = {
        {224, 0, 0, 251}, {239, 255, 255, 250}, {255, 255, 255, 255}, {0, 0, 0, 0}};
    for (size_t i = 0; i < sizeof(bad_dst) / sizeof(bad_dst[0]); i++) {
        v4_pkt(p, sizeof(p));
        v4_addr(p, 16, bad_dst[i][0], bad_dst[i][1], bad_dst[i][2], bad_dst[i][3]);
        CHECK(v4_sent(p, sizeof(p), 11, 0) == 0);
        CHECK(v4_sent(p, sizeof(p), 3, 4) == 0);
    }
    /* Class E is not a broadcast or multicast destination. */
    v4_pkt(p, sizeof(p));
    v4_addr(p, 16, 240, 0, 0, 1);
    CHECK(v4_sent(p, sizeof(p), 11, 0) == 1);

    /* Source that does not name a single host: network 0, loopback,
     * multicast, Class E (which holds 255.255.255.255). */
    const uint8_t bad_src[][4] = {{0, 0, 0, 0},   {0, 1, 2, 3},        {127, 0, 0, 1},
                                  {127, 9, 9, 9}, {224, 0, 0, 1},      {239, 1, 1, 1},
                                  {240, 0, 0, 1}, {255, 255, 255, 255}};
    for (size_t i = 0; i < sizeof(bad_src) / sizeof(bad_src[0]); i++) {
        v4_pkt(p, sizeof(p));
        v4_addr(p, 12, bad_src[i][0], bad_src[i][1], bad_src[i][2], bad_src[i][3]);
        CHECK(v4_sent(p, sizeof(p), 11, 0) == 0);
        CHECK(v4_sent(p, sizeof(p), 3, 4) == 0);
    }
    v4_pkt(p, sizeof(p));
    v4_addr(p, 12, 1, 0, 0, 0);
    CHECK(v4_sent(p, sizeof(p), 11, 0) == 1);

    /* ICMP error messages draw none; query messages may. */
    const uint8_t errs[] = {3, 4, 5, 11, 12};
    const uint8_t queries[] = {0, 8, 13, 14, 15, 16, 17, 18};
    v4_pkt(p, sizeof(p));
    p[9] = 1;
    v4_csum(p);
    for (size_t i = 0; i < sizeof(errs); i++) {
        p[20] = errs[i];
        CHECK(v4_sent(p, sizeof(p), 11, 0) == 0);
        CHECK(v4_sent(p, sizeof(p), 3, 4) == 0);
    }
    for (size_t i = 0; i < sizeof(queries); i++) {
        p[20] = queries[i];
        CHECK(v4_sent(p, sizeof(p), 11, 0) == 1);
    }
    /* ICMP with no type octet: cannot rule out an error. */
    v4_pkt(p, 20);
    p[9] = 1;
    v4_csum(p);
    CHECK(v4_sent(p, 20, 11, 0) == 0);
    /* Nor when the total length ends at the header: the octet after it
     * (padding, here holding an Echo Request type) is not its type. */
    v4_pkt(p, 28);
    p[3] = 20;
    p[9] = 1;
    p[20] = 8;
    v4_csum(p);
    CHECK(v4_sent(p, 28, 11, 0) == 0);
    p[3] = 28;
    v4_csum(p);
    CHECK(v4_sent(p, 28, 11, 0) == 1);

    /* RFC 1812 5.2.2 header checks: bad checksum, total length < header. */
    v4_pkt(p, sizeof(p));
    p[11] ^= 1;
    CHECK(v4_sent(p, sizeof(p), 11, 0) == 0);
    v4_pkt(p, sizeof(p));
    p[2] = 0;
    p[3] = 19;
    v4_csum(p);
    CHECK(v4_sent(p, sizeof(p), 11, 0) == 0);
}

static void
test_v4_malformed(void)
{
    uint8_t p[64];

    /* Truncated or inconsistent headers: nothing sent, nothing read past len. */
    v4_pkt(p, sizeof(p));
    CHECK(v4_sent(p, 0, 11, 0) == 0);
    CHECK(v4_sent(p, 19, 11, 0) == 0);
    p[0] = 0x44; /* IHL 4 */
    v4_csum(p);
    CHECK(v4_sent(p, sizeof(p), 11, 0) == 0);
    /* IHL 15 = 60 bytes, total length and checksum valid, cut to 40: only
     * the IHL-within-length guard refuses it. */
    v4_pkt(p, sizeof(p));
    p[0] = 0x4F;
    v4_csum(p);
    CHECK(v4_sent(p, 60, 11, 0) == 1);
    CHECK(v4_sent(p, 40, 11, 0) == 0);

    /* Options (IHL 6) with a valid header: sent, quoting ihl + 8. */
    v4_pkt(p, sizeof(p));
    p[0] = 0x46;
    v4_csum(p);
    CHECK(v4_sent(p, sizeof(p), 11, 0) == 1);
    CHECK(g_cap.len == 20 + 8 + 24 + 8);
}

static void
test_v6_eligibility(void)
{
    uint8_t p[128];

    v6_pkt(p, sizeof(p));
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 1);
    CHECK(v6_sent(p, sizeof(p), 2, 0) == 1);
    CHECK(v6_sent(p, sizeof(p), 1, 3) == 1);

    /* (e.6) Unspecified or multicast source; loopback (RFC 4291 2.5.3: the
     * error would carry a loopback destination off the node). */
    v6_pkt(p, sizeof(p));
    memset(p + 8, 0, 16);
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 0);
    CHECK(v6_sent(p, sizeof(p), 2, 0) == 0);
    p[23] = 1; /* ::1 */
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 0);
    p[8] = 0xFF; /* ff00::1 */
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 0);
    CHECK(v6_sent(p, sizeof(p), 2, 0) == 0);
    p[8] = 0xFE; /* fe00::1: unicast */
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 1);

    /* (e.3) Multicast destination: only Packet Too Big. */
    v6_pkt(p, sizeof(p));
    p[24] = 0xFF;
    p[25] = 0x02;
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 0);
    CHECK(v6_sent(p, sizeof(p), 1, 3) == 0);
    CHECK(v6_sent(p, sizeof(p), 2, 0) == 1);

    /* (e.1, e.2) ICMPv6 errors and Redirect draw none, other informational
     * messages may. */
    const uint8_t errs[] = {1, 2, 3, 4, 100, 127, 137};
    const uint8_t infos[] = {128, 129, 133, 135, 136, 255};
    v6_pkt(p, sizeof(p));
    p[6] = 58;
    for (size_t i = 0; i < sizeof(errs); i++) {
        p[40] = errs[i];
        CHECK(v6_sent(p, sizeof(p), 3, 0) == 0);
        CHECK(v6_sent(p, sizeof(p), 2, 0) == 0);
    }
    for (size_t i = 0; i < sizeof(infos); i++) {
        p[40] = infos[i];
        CHECK(v6_sent(p, sizeof(p), 3, 0) == 1);
    }
    /* ICMPv6 with no type octet: cannot rule out an error. */
    CHECK(v6_sent(p, 40, 3, 0) == 0);

    /* Behind Hop-by-Hop (8), Destination Options (16) and AH (24 bytes). */
    v6_pkt(p, sizeof(p));
    p[6] = 0;
    p[40] = 60; /* HbH -> DestOpts, len 0 */
    p[48] = 51; /* DestOpts -> AH, len 1 */
    p[49] = 1;
    p[64] = 58; /* AH -> ICMPv6, payload len 4: (4 + 2) * 4 = 24 */
    p[65] = 4;
    p[88] = 1; /* Destination Unreachable */
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 0);
    p[88] = 128; /* Echo Request */
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 1);
    p[64] = 17; /* AH -> UDP */
    p[88] = 1;
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 1);

    /* Behind a Routing header (Hdr Ext Len 2 = 24 bytes). */
    v6_pkt(p, sizeof(p));
    p[6] = 43;
    p[40] = 58;
    p[41] = 2;
    p[64] = 3;
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 0);

    /* First fragment (offset 0, M set): the ICMPv6 type is visible. */
    v6_pkt(p, sizeof(p));
    p[6] = 44;
    p[40] = 58;
    p[43] = 0x01;
    p[48] = 1;
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 0);
    p[48] = 128;
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 1);
    p[40] = 17;
    CHECK(v6_sent(p, sizeof(p), 2, 0) == 1);

    /* Non-first fragment: RFC 4443 2.4 (e) has no fragment rule (RFC 8200
     * 4.5 even sends Parameter Problem about fragments), so one whose Fragment
     * header names a plain upper layer may draw one. One that names ICMPv6, or
     * an extension header an ICMPv6 error could sit behind, hides it: none.
     * The data after the Fragment header looks like headers (Destination
     * Options, then ICMPv6) and must not be read as such: the last case would
     * then see an Echo Request. Offsets 1 and 181 (8-octet units). */
    const uint8_t offs[][2] = {{0x00, 0x08}, {0x05, 0xA8}};
    const uint8_t hidden[] = {58, 0, 43, 44, 51, 60};
    for (size_t o = 0; o < sizeof(offs) / sizeof(offs[0]); o++) {
        v6_pkt(p, sizeof(p));
        p[6] = 44;
        p[42] = offs[o][0];
        p[43] = offs[o][1];
        p[48] = 58;                                /* "next header" ICMPv6, "length" 0 */
        p[56] = 1;                                 /* "type" Destination Unreachable */
        for (uint8_t up = 6; up <= 17; up += 11) { /* TCP, UDP */
            p[40] = up;
            CHECK(v6_sent(p, sizeof(p), 3, 0) == 1);
            CHECK(v6_sent(p, sizeof(p), 2, 0) == 1);
        }
        for (size_t i = 0; i < sizeof(hidden); i++) {
            p[40] = hidden[i];
            CHECK(v6_sent(p, sizeof(p), 3, 0) == 0);
            CHECK(v6_sent(p, sizeof(p), 2, 0) == 0);
        }
        p[40] = 58;
        p[48] = 128; /* Echo Request if the data were read as the header */
        CHECK(v6_sent(p, sizeof(p), 3, 0) == 0);
    }

    /* ESP and No Next Header end the chain: not ICMPv6. */
    v6_pkt(p, sizeof(p));
    p[6] = 50;
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 1);
    p[6] = 59;
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 1);
}

static void
test_v6_malformed(void)
{
    uint8_t p[128];

    /* Extension chain running off the end: nothing sent. */
    v6_pkt(p, sizeof(p));
    p[6] = 0;
    p[40] = 58;
    p[41] = 1; /* claims 16 bytes, 8 present */
    CHECK(v6_sent(p, 48, 3, 0) == 0);
    CHECK(v6_sent(p, 41, 3, 0) == 0); /* Hdr Ext Len itself missing */
    CHECK(v6_sent(p, 40, 3, 0) == 0); /* whole header missing */
    p[41] = 255;                      /* 2048 bytes */
    CHECK(v6_sent(p, sizeof(p), 2, 0) == 0);

    /* Fragment header cut short. Whole, it names a non-first UDP fragment,
     * which may draw an error, so only its length check refuses these. */
    v6_pkt(p, sizeof(p));
    p[6] = 44;
    p[40] = 17;
    p[42] = 0x05; /* offset 181 */
    p[43] = 0xA8;
    CHECK(v6_sent(p, 48, 3, 0) == 1);
    for (size_t n = 40; n < 48; n++) {
        CHECK(v6_sent(p, n, 3, 0) == 0);
        CHECK(v6_sent(p, n, 2, 0) == 0);
    }

    /* Hop-by-Hop and AH cut before their length octet. Whole, with length
     * octet 0 (8 bytes either way) and then UDP, they may draw an error. */
    const uint8_t hdrs[] = {0, 51};
    for (size_t i = 0; i < sizeof(hdrs); i++) {
        v6_pkt(p, sizeof(p));
        p[6] = hdrs[i];
        p[40] = 17;
        CHECK(v6_sent(p, 48, 3, 0) == 1);
        CHECK(v6_sent(p, 41, 3, 0) == 0);
        CHECK(v6_sent(p, 40, 3, 0) == 0);
    }

    /* AH cut short. */
    v6_pkt(p, sizeof(p));
    p[6] = 51;
    p[41] = 4; /* 24 bytes */
    CHECK(v6_sent(p, 60, 3, 0) == 0);

    /* Chain of 8-byte Destination Options headers at 40, 48, ..., 120. */
    v6_pkt(p, sizeof(p));
    p[6] = 60;
    for (size_t off = 40; off < sizeof(p); off += 8)
        p[off] = 60;
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 0); /* the one at 120 names a 17th */
    CHECK(v6_sent(p, 120, 2, 0) == 0);
    p[120] = 17; /* the last one names UDP: walked to the end */
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 1);
}

/* The walk reads no further than 40 + Payload Length, nor than the buffer. */
static void
test_v6_payload_length(void)
{
    uint8_t p[128];

    /* Payload Length 8: one Destination Options header naming ICMPv6, and a
     * byte past the declared end that would read as an Echo Request. */
    v6_pkt(p, 48);
    p[6] = 60;
    p[40] = 58;
    p[48] = 128;
    CHECK(v6_sent(p, 48, 3, 0) == 0);
    CHECK(v6_sent(p, 49, 3, 0) == 0);
    p[5] = 16; /* declare the ICMPv6 type too: now it is seen */
    CHECK(v6_sent(p, 49, 3, 0) == 1);

    /* A header that ends past the declared length, inside the buffer. */
    v6_pkt(p, sizeof(p));
    p[5] = 8;
    p[6] = 0;
    p[40] = 17;
    p[41] = 1; /* 16 bytes */
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 0);
    p[5] = 16;
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 1);

    /* Declared longer than the buffer (a quote of a cut packet): the buffer
     * bounds the walk, as before. */
    v6_pkt(p, sizeof(p));
    p[4] = 0x05; /* 1280 + 8 */
    p[5] = 0x08;
    p[6] = 58;
    p[40] = 128;
    CHECK(v6_sent(p, 48, 3, 0) == 1);
    p[40] = 1;
    CHECK(v6_sent(p, 48, 3, 0) == 0);

    /* Payload Length 0: a plain upper layer at the fixed header may draw an
     * error; ICMPv6 or a Hop-by-Hop header (a jumbogram, RFC 2675) cannot be
     * read and draws none. */
    v6_pkt(p, sizeof(p));
    p[4] = p[5] = 0;
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 1);
    p[6] = 58;
    p[40] = 128;
    CHECK(v6_sent(p, sizeof(p), 3, 0) == 0);
    p[6] = 0; /* Hop-by-Hop with a Jumbo Payload option, then UDP */
    p[40] = 17;
    p[41] = 0;
    p[42] = 0xC2;
    p[43] = 4;
    p[44] = 0x00;
    p[45] = 0x01; /* 65536 + 8 */
    p[46] = 0x00;
    p[47] = 0x08;
    CHECK(v6_sent(p, sizeof(p), 2, 0) == 0);
}

/* Only an error that may be sent takes a token; the result tells the caller
 * which of the four outcomes it got. */
static void
test_result_and_bucket(void)
{
    const uint8_t src4[4] = {10, 0, 0, 1};
    const uint8_t src6[16] = {0xFD, [15] = 1};
    uint8_t ok4[48], bad4[48], ok6[64], bad6[64];
    v4_pkt(ok4, sizeof(ok4));
    v4_pkt(bad4, sizeof(bad4));
    v4_addr(bad4, 16, 224, 0, 0, 251);
    v6_pkt(ok6, sizeof(ok6));
    v6_pkt(bad6, sizeof(bad6));
    bad6[6] = 58;
    bad6[40] = 1; /* about an ICMPv6 error */

    mqvpn_ptb_bucket_t b;
    mqvpn_ptb_bucket_init(&b);
    reset_cap();
    for (int i = 0; i < 3 * MQVPN_PTB_RATE_LIMIT; i++) {
        CHECK(mqvpn_icmp_send_v4(capture, NULL, &b, 1000, src4, 11, 0, 0, bad4,
                                 sizeof(bad4)) == MQVPN_ICMP_SUPPRESSED);
        CHECK(mqvpn_icmp_send_v6(capture, NULL, &b, 1000, src6, 3, 0, 0, bad6,
                                 sizeof(bad6)) == MQVPN_ICMP_SUPPRESSED);
        CHECK(mqvpn_icmp_send_v4(NULL, NULL, &b, 1000, src4, 11, 0, 0, ok4,
                                 sizeof(ok4)) == MQVPN_ICMP_INVALID);
    }
    CHECK(g_cap.called == 0);
    CHECK(b.tokens == MQVPN_PTB_RATE_LIMIT); /* untouched */

    for (int i = 0; i < MQVPN_PTB_RATE_LIMIT / 2; i++) {
        CHECK(mqvpn_icmp_send_v4(capture, NULL, &b, 1000, src4, 11, 0, 0, ok4,
                                 sizeof(ok4)) == MQVPN_ICMP_SENT);
        CHECK(mqvpn_icmp_send_v6(capture, NULL, &b, 1000, src6, 2, 0, 1280, ok6,
                                 sizeof(ok6)) == MQVPN_ICMP_SENT);
    }
    CHECK(g_cap.called == MQVPN_PTB_RATE_LIMIT);
    CHECK(mqvpn_icmp_send_v4(capture, NULL, &b, 1999, src4, 11, 0, 0, ok4, sizeof(ok4)) ==
          MQVPN_ICMP_RATE_LIMITED);
    CHECK(mqvpn_icmp_send_v6(capture, NULL, &b, 1999, src6, 3, 0, 0, ok6, sizeof(ok6)) ==
          MQVPN_ICMP_RATE_LIMITED);
    CHECK(g_cap.called == MQVPN_PTB_RATE_LIMIT);
    CHECK(mqvpn_icmp_send_v4(capture, NULL, &b, 2000, src4, 11, 0, 0, ok4, sizeof(ok4)) ==
          MQVPN_ICMP_SENT);
}

/* ── TTL / hop limit decrement ── */

static void
test_dec_ttl(void)
{
    /* As the ID runs through every value, so does the header checksum: the
     * end-around carry (checksum 0xFFxx) is among them. */
    int bad = 0, carries = 0;
    for (uint32_t id = 0; id <= 0xFFFF; id++) {
        /* IPv4, IHL 5, length 20, ID, TTL 64, UDP, addresses 0. */
        uint8_t h[20] = {0x45, 0, 0, 20, (uint8_t)(id >> 8), (uint8_t)id, 0, 0, 64, 17};
        uint16_t ck = ref_inet_fold(h, 20);
        h[10] = (uint8_t)(ck >> 8);
        h[11] = (uint8_t)ck;
        carries += h[10] == 0xFF;
        uint8_t before[20];
        memcpy(before, h, sizeof(h));
        mqvpn_ip_dec_ttl(h, 4);
        bad += h[8] != 63 || ref_inet_fold(h, 20) != 0 || memcmp(h, before, 8) != 0 ||
               h[9] != before[9] || memcmp(h + 12, before + 12, 8) != 0;
    }
    CHECK(bad == 0);
    CHECK(carries > 0);

    uint8_t h6[40], before6[40];
    for (int i = 0; i < 40; i++)
        h6[i] = (uint8_t)(0x60 + i);
    h6[7] = 64;
    memcpy(before6, h6, sizeof(h6));
    mqvpn_ip_dec_ttl(h6, 6);
    CHECK(h6[7] == 63);
    CHECK(memcmp(h6, before6, 7) == 0 && memcmp(h6 + 8, before6 + 8, 32) == 0);
}

int
main(void)
{
    test_v4_ptb_layout_and_checksums();
    test_v4_time_exceeded_zero_mtu();
    test_v4_quote_len_caps_at_ihl_plus_8();
    test_v4_guards();
    test_v6_ptb_layout_and_checksum();
    test_v6_truncates_to_min_mtu();
    test_v6_guards();
    test_v4_eligibility();
    test_v4_malformed();
    test_v6_eligibility();
    test_v6_malformed();
    test_v6_payload_length();
    test_result_and_bucket();
    test_dec_ttl();

    if (g_failed) {
        fprintf(stderr, "test_icmp: %d CHECK(s) FAILED\n", g_failed);
        return 1;
    }
    printf("test_icmp: all OK\n");
    return 0;
}
