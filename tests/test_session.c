// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_session.c — unit tests for IP-offset based session table lookup
 *
 * Validates the offset calculation used in svr_tun_read_handler
 * for O(1) session routing.
 *
 * Build: cc -o tests/test_session tests/test_session.c src/addr_pool.c src/log.c -Isrc
 */
#include "addr_pool.h"
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

static int g_pass = 0, g_fail = 0;

#define ASSERT_EQ_INT(a, b, msg)                                               \
    do {                                                                       \
        if ((a) == (b)) {                                                      \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s]: %d != %d\n", msg, (int)(a), (int)(b)); \
        }                                                                      \
    } while (0)

#define ASSERT_EQ_STR(a, b, msg)                                         \
    do {                                                                 \
        if (strcmp((a), (b)) == 0) {                                     \
            g_pass++;                                                    \
        } else {                                                         \
            g_fail++;                                                    \
            fprintf(stderr, "FAIL [%s]: '%s' != '%s'\n", msg, (a), (b)); \
        }                                                                \
    } while (0)

#define ASSERT_TRUE(cond, msg)                   \
    do {                                         \
        if (cond) {                              \
            g_pass++;                            \
        } else {                                 \
            g_fail++;                            \
            fprintf(stderr, "FAIL [%s]\n", msg); \
        }                                        \
    } while (0)

static void
test_offset_calculation(void)
{
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "10.0.0.0/24"), 0, "pool init");

    /* Base is 10.0.0.0 */
    char base_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &pool.base, base_str, sizeof(base_str));
    ASSERT_EQ_STR(base_str, "10.0.0.0", "base address");

    /* Alloc first IP — should be 10.0.0.2 (offset=2, .1 is server) */
    struct in_addr ip1;
    ASSERT_EQ_INT(mqvpn_addr_pool_alloc(&pool, &ip1), 0, "alloc ip1");
    char ip1_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip1, ip1_str, sizeof(ip1_str));
    ASSERT_EQ_STR(ip1_str, "10.0.0.2", "first alloc is .2");

    /* Offset calculation (same as svr_tun_read_handler) */
    uint32_t offset1 = ntohl(ip1.s_addr) - ntohl(pool.base.s_addr);
    ASSERT_EQ_INT(offset1, 2, "offset of .2 is 2");

    /* Alloc second IP — should be 10.0.0.3 (offset=3) */
    struct in_addr ip2;
    ASSERT_EQ_INT(mqvpn_addr_pool_alloc(&pool, &ip2), 0, "alloc ip2");
    char ip2_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip2, ip2_str, sizeof(ip2_str));
    ASSERT_EQ_STR(ip2_str, "10.0.0.3", "second alloc is .3");

    uint32_t offset2 = ntohl(ip2.s_addr) - ntohl(pool.base.s_addr);
    ASSERT_EQ_INT(offset2, 3, "offset of .3 is 3");

    /* Different offsets should be different */
    ASSERT_TRUE(offset1 != offset2, "offsets are different");
}

static void
test_offset_boundary(void)
{
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "10.0.0.0/24"), 0,
                  "pool init for boundary test");

    struct in_addr server_ip;
    mqvpn_addr_pool_server_addr(&pool, &server_ip);
    uint32_t server_offset = ntohl(server_ip.s_addr) - ntohl(pool.base.s_addr);
    ASSERT_EQ_INT(server_offset, 1, "server offset is 1");

    uint8_t seen[255] = {0};
    struct in_addr ip;
    int count = 0;
    for (int i = 0; i < 253; i++) {
        ASSERT_EQ_INT(mqvpn_addr_pool_alloc(&pool, &ip), 0, "alloc");
        uint32_t off = ntohl(ip.s_addr) - ntohl(pool.base.s_addr);
        ASSERT_TRUE(off >= 2 && off <= 254, "offset in valid range");
        ASSERT_EQ_INT(seen[off], 0, "offset not seen before");
        seen[off] = 1;
        count++;
    }
    ASSERT_EQ_INT(count, 253, "all 253 IPs allocated");

    for (int off = 2; off <= 254; off++) {
        ASSERT_EQ_INT(seen[off], 1, "offset covered");
    }

    struct in_addr extra;
    ASSERT_TRUE(mqvpn_addr_pool_alloc(&pool, &extra) < 0,
                "pool exhausted after 253 allocs");
}

static void
test_release_and_realloc(void)
{
    /* Use /30: only 1 client slot (.2), so release + realloc MUST return same IP */
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "192.168.1.0/30"), 0,
                  "pool init 192.168.1.0/30");

    struct in_addr ip1;
    ASSERT_EQ_INT(mqvpn_addr_pool_alloc(&pool, &ip1), 0, "alloc ip1");

    uint32_t off1 = ntohl(ip1.s_addr) - ntohl(pool.base.s_addr);
    ASSERT_TRUE(off1 >= 2 && off1 <= 254, "ip1 has valid offset");

    /* Pool exhausted: only 1 client slot */
    struct in_addr tmp;
    ASSERT_TRUE(mqvpn_addr_pool_alloc(&pool, &tmp) < 0, "pool exhausted");

    mqvpn_addr_pool_release(&pool, &ip1);

    struct in_addr ip2;
    ASSERT_EQ_INT(mqvpn_addr_pool_alloc(&pool, &ip2), 0, "realloc after release");
    ASSERT_EQ_INT(ip2.s_addr, ip1.s_addr, "realloc reuses released IP");
}

static void
test_session_table_simulation(void)
{
    /* Simulate what the server does: sessions[offset] = conn */
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "10.0.0.0/24"), 0,
                  "pool init for simulation");

    /* Simulate session table */
    int sessions[MQVPN_ADDR_POOL_MAX + 1]; /* 0=unused, nonzero=active */
    memset(sessions, 0, sizeof(sessions));
    int n_sessions = 0;

    /* Allocate 3 IPs and register */
    struct in_addr ips[3];
    for (int i = 0; i < 3; i++) {
        ASSERT_EQ_INT(mqvpn_addr_pool_alloc(&pool, &ips[i]), 0, "alloc for sim");
        uint32_t off = ntohl(ips[i].s_addr) - ntohl(pool.base.s_addr);
        sessions[off] = i + 1; /* nonzero = active */
        n_sessions++;
    }
    ASSERT_EQ_INT(n_sessions, 3, "3 sessions registered");

    /* Simulate packet routing: dst=10.0.0.3 → offset=3 → sessions[3] */
    struct in_addr dst;
    inet_pton(AF_INET, "10.0.0.3", &dst);
    uint32_t lookup_off = ntohl(dst.s_addr) - ntohl(pool.base.s_addr);
    ASSERT_EQ_INT(lookup_off, 3, "lookup offset for .3");
    ASSERT_TRUE(sessions[lookup_off] != 0, "session found for .3");

    /* Unknown IP → no session */
    inet_pton(AF_INET, "10.0.0.100", &dst);
    lookup_off = ntohl(dst.s_addr) - ntohl(pool.base.s_addr);
    ASSERT_EQ_INT(sessions[lookup_off], 0, "no session for .100");

    /* Remove session for .2 */
    uint32_t off_to_remove = ntohl(ips[0].s_addr) - ntohl(pool.base.s_addr);
    sessions[off_to_remove] = 0;
    n_sessions--;
    ASSERT_EQ_INT(n_sessions, 2, "2 sessions after removal");

    /* .2 no longer found, .3 and .4 still found */
    inet_pton(AF_INET, "10.0.0.2", &dst);
    lookup_off = ntohl(dst.s_addr) - ntohl(pool.base.s_addr);
    ASSERT_EQ_INT(sessions[lookup_off], 0, "session removed for .2");

    inet_pton(AF_INET, "10.0.0.4", &dst);
    lookup_off = ntohl(dst.s_addr) - ntohl(pool.base.s_addr);
    ASSERT_TRUE(sessions[lookup_off] != 0, "session still active for .4");
}

/* ---- CIDR parsing error tests ---- */

static void
test_invalid_cidr_no_slash(void)
{
    mqvpn_addr_pool_t pool;
    ASSERT_TRUE(mqvpn_addr_pool_init(&pool, "10.0.0.0") < 0,
                "CIDR without slash rejected");
}

static void
test_invalid_cidr_bad_prefix(void)
{
    mqvpn_addr_pool_t pool;

    /* Prefix > 30 → rejected */
    ASSERT_TRUE(mqvpn_addr_pool_init(&pool, "10.0.0.0/31") < 0, "prefix /31 rejected");
    ASSERT_TRUE(mqvpn_addr_pool_init(&pool, "10.0.0.0/32") < 0, "prefix /32 rejected");

    /* Prefix < 16 → rejected */
    ASSERT_TRUE(mqvpn_addr_pool_init(&pool, "10.0.0.0/15") < 0, "prefix /15 rejected");
    ASSERT_TRUE(mqvpn_addr_pool_init(&pool, "10.0.0.0/8") < 0, "prefix /8 rejected");

    /* Prefix > 32 → rejected */
    ASSERT_TRUE(mqvpn_addr_pool_init(&pool, "10.0.0.0/33") < 0, "prefix /33 rejected");
}

static void
test_cidr_wrapping_base(void)
{
    mqvpn_addr_pool_t pool;

    /* A base so high that base + pool_size wraps past 255.255.255.255 is
     * rejected: a wrapped allocation could yield 0.0.0.0, which defeats the
     * server's "assigned_ip.s_addr != 0" liveness checks, and
     * mqvpn_addr_pool_release's underflow guard could never release it. */
    ASSERT_TRUE(mqvpn_addr_pool_init(&pool, "255.255.255.254/16") < 0,
                "wrapping /16 base rejected");
    ASSERT_TRUE(mqvpn_addr_pool_init(&pool, "255.255.255.128/24") < 0,
                "wrapping /24 base rejected");

    /* Highest non-wrapping /24 stays accepted (non-aligned bases are legal;
     * see test_cidr_non_aligned). base + pool_size = 255.255.255.255 here. */
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "255.255.255.1/24"), 0,
                  "highest non-wrapping base accepted");
}

static void
test_invalid_cidr_bad_ip(void)
{
    mqvpn_addr_pool_t pool;
    ASSERT_TRUE(mqvpn_addr_pool_init(&pool, "999.0.0.0/24") < 0, "invalid IP rejected");
    ASSERT_TRUE(mqvpn_addr_pool_init(&pool, "not.an.ip/24") < 0, "non-IP rejected");
}

static void
test_invalid_cidr_empty_prefix(void)
{
    mqvpn_addr_pool_t pool;
    /* "10.0.0.0/" → strtol on empty string → endptr == slash+1 → rejected */
    ASSERT_TRUE(mqvpn_addr_pool_init(&pool, "10.0.0.0/") < 0, "empty prefix rejected");
    /* Non-numeric prefix */
    ASSERT_TRUE(mqvpn_addr_pool_init(&pool, "10.0.0.0/abc") < 0,
                "non-numeric prefix rejected");
}

static void
test_subnet_size_28(void)
{
    /* /28 = 16 addresses, 14 usable (minus network + broadcast) */
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "10.0.0.0/28"), 0, "pool init /28");
    ASSERT_EQ_INT(pool.pool_size, 14, "/28 has 14 usable addresses");

    /* Allocate all client IPs (skip .1 server → 13 client IPs: .2 through .14) */
    struct in_addr ip;
    int count = 0;
    while (mqvpn_addr_pool_alloc(&pool, &ip) == 0)
        count++;
    ASSERT_EQ_INT(count, 13, "/28 yields 13 client IPs");

    /* Exhausted */
    ASSERT_TRUE(mqvpn_addr_pool_alloc(&pool, &ip) < 0, "/28 pool exhausted");
}

/* The subnet's broadcast and network addresses, from any base in it. */
static void
test_is_broadcast(void)
{
    mqvpn_addr_pool_t pool;
    struct in_addr a;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "10.0.0.0/25"), 0, "pool init /25");
    const char *bcast[] = {"10.0.0.127", "10.0.0.0"};
    const char *other[] = {"10.0.0.1",   "10.0.0.126",      "10.0.0.128",
                           "10.0.0.255", "255.255.255.255", "10.0.1.127"};
    for (size_t i = 0; i < sizeof(bcast) / sizeof(bcast[0]); i++) {
        inet_pton(AF_INET, bcast[i], &a);
        ASSERT_TRUE(mqvpn_addr_pool_is_broadcast(&pool, &a), bcast[i]);
    }
    for (size_t i = 0; i < sizeof(other) / sizeof(other[0]); i++) {
        inet_pton(AF_INET, other[i], &a);
        ASSERT_TRUE(!mqvpn_addr_pool_is_broadcast(&pool, &a), other[i]);
    }

    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "172.16.5.9/16"), 0, "pool init /16");
    inet_pton(AF_INET, "172.16.255.255", &a);
    ASSERT_TRUE(mqvpn_addr_pool_is_broadcast(&pool, &a), "/16 broadcast");
    inet_pton(AF_INET, "172.16.0.0", &a);
    ASSERT_TRUE(mqvpn_addr_pool_is_broadcast(&pool, &a), "/16 network");
    inet_pton(AF_INET, "172.16.0.255", &a);
    ASSERT_TRUE(!mqvpn_addr_pool_is_broadcast(&pool, &a), "/16 x.x.0.255 is a host");

    /* A non-aligned base hands out its subnet's broadcast address. */
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "10.0.0.5/24"), 0, "pool init 10.0.0.5/24");
    inet_pton(AF_INET, "10.0.0.255", &a);
    ASSERT_TRUE(mqvpn_addr_pool_is_broadcast(&pool, &a), "10.0.0.5/24: .255 broadcast");
    ASSERT_TRUE(mqvpn_addr_pool_offset(&pool, &a) != 0, "10.0.0.5/24: .255 handed out");
}

static void
test_subnet_size_16(void)
{
    /* /16 = 65534 usable, but capped at MQVPN_ADDR_POOL_MAX (254) */
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "172.16.0.0/16"), 0, "pool init /16");
    ASSERT_EQ_INT(pool.pool_size, MQVPN_ADDR_POOL_MAX,
                  "/16 capped at MQVPN_ADDR_POOL_MAX");
}

static void
test_release_outside_range(void)
{
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "10.0.0.0/28"), 0, "pool init /28");

    struct in_addr ip1;
    ASSERT_EQ_INT(mqvpn_addr_pool_alloc(&pool, &ip1), 0, "alloc ip1");

    uint8_t used_before[MQVPN_ADDR_POOL_MAX + 1];
    memcpy(used_before, pool.used, sizeof(used_before));
    uint32_t next_before = pool.next;

    struct in_addr outside;
    inet_pton(AF_INET, "172.16.0.1", &outside);
    mqvpn_addr_pool_release(&pool, &outside);

    ASSERT_EQ_INT(memcmp(pool.used, used_before, sizeof(used_before)), 0,
                  "used bitmap unchanged after outside release");
    ASSERT_EQ_INT(pool.next, next_before, "next pointer unchanged");
}

static void
test_release_double_free(void)
{
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "10.0.0.0/28"), 0, "pool init /28");

    /* /28 = 16 addrs total; pool_size=14 usable (exclude .0 network, .15 broadcast) */
    struct in_addr ip1, ip2;
    ASSERT_EQ_INT(mqvpn_addr_pool_alloc(&pool, &ip1), 0, "alloc ip1");
    ASSERT_EQ_INT(mqvpn_addr_pool_alloc(&pool, &ip2), 0, "alloc ip2");

    mqvpn_addr_pool_release(&pool, &ip1);
    mqvpn_addr_pool_release(&pool, &ip1); /* double free — should be no-op */

    int remaining = 0;
    struct in_addr tmp;
    while (mqvpn_addr_pool_alloc(&pool, &tmp) == 0)
        remaining++;

    /* 13 client slots (offsets 2-14) - 1 (ip2 in use at offset 3) = 12 available */
    ASSERT_EQ_INT(remaining, 12, "double free didn't create phantom slot");
}

static void
test_fragmented_allocation(void)
{
    /* Exhaust the pool, release 2, then verify those 2 are reusable */
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "10.0.0.0/28"), 0,
                  "pool init /28 for fragmented test");

    /* Allocate all 13 client IPs (.2-.14) */
    struct in_addr ips[13];
    for (int i = 0; i < 13; i++) {
        ASSERT_EQ_INT(mqvpn_addr_pool_alloc(&pool, &ips[i]), 0, "alloc for frag test");
    }

    /* Pool is exhausted */
    struct in_addr extra;
    ASSERT_TRUE(mqvpn_addr_pool_alloc(&pool, &extra) < 0,
                "pool exhausted before release");

    /* Release 2 IPs in the middle (create holes) */
    uint32_t base_h = ntohl(pool.base.s_addr);
    uint32_t rel1_off = ntohl(ips[2].s_addr) - base_h; /* .4 */
    uint32_t rel2_off = ntohl(ips[6].s_addr) - base_h; /* .8 */
    mqvpn_addr_pool_release(&pool, &ips[2]);
    mqvpn_addr_pool_release(&pool, &ips[6]);

    /* Allocate 2 — must reuse the released offsets (no others available) */
    struct in_addr fill1, fill2;
    ASSERT_EQ_INT(mqvpn_addr_pool_alloc(&pool, &fill1), 0, "fill hole 1");
    ASSERT_EQ_INT(mqvpn_addr_pool_alloc(&pool, &fill2), 0, "fill hole 2");

    uint32_t fill1_off = ntohl(fill1.s_addr) - base_h;
    uint32_t fill2_off = ntohl(fill2.s_addr) - base_h;

    /* Both released offsets should be re-assigned */
    ASSERT_TRUE((fill1_off == rel1_off || fill1_off == rel2_off),
                "first fill reuses released offset");
    ASSERT_TRUE((fill2_off == rel1_off || fill2_off == rel2_off),
                "second fill reuses released offset");
    ASSERT_TRUE(fill1_off != fill2_off, "fills are different offsets");

    /* Pool is exhausted again */
    ASSERT_TRUE(mqvpn_addr_pool_alloc(&pool, &extra) < 0, "pool exhausted after re-fill");
}

static void
test_server_addr(void)
{
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "172.16.5.0/24"), 0,
                  "pool init for server_addr test");

    struct in_addr svr;
    mqvpn_addr_pool_server_addr(&pool, &svr);
    char str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &svr, str, sizeof(str));
    ASSERT_EQ_STR(str, "172.16.5.1", "server addr is .1");
}

static void
test_prefix_boundary_16(void)
{
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "10.0.0.0/16"), 0, "prefix /16 accepted");
    ASSERT_EQ_INT(pool.prefix_len, 16, "prefix_len is 16");
}

static void
test_prefix_boundary_30(void)
{
    /* /30 = 4 addresses, 2 usable */
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "10.0.0.0/30"), 0, "prefix /30 accepted");
    ASSERT_EQ_INT(pool.pool_size, 2, "/30 has 2 usable addresses");

    /* .1 is server, .2 is the only client */
    struct in_addr ip;
    ASSERT_EQ_INT(mqvpn_addr_pool_alloc(&pool, &ip), 0, "/30 alloc .2");

    char str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip, str, sizeof(str));
    ASSERT_EQ_STR(str, "10.0.0.2", "/30 first alloc is .2");

    /* Pool should be exhausted now (.1 is server) */
    ASSERT_TRUE(mqvpn_addr_pool_alloc(&pool, &ip) < 0, "/30 exhausted after 1 client");
}

/* ---- IPv6 pool tests ---- */

static void
test_ipv6_pool_init(void)
{
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "10.0.0.0/24"), 0,
                  "v4 pool init for v6 test");
    ASSERT_EQ_INT(mqvpn_addr_pool_init6(&pool, "fd00:abcd::/112"), 0, "v6 pool init");
    ASSERT_EQ_INT(pool.has_v6, 1, "has_v6 set");
    ASSERT_EQ_INT(pool.prefix6, 112, "prefix6 is 112");
}

static void
test_ipv6_pool_get6(void)
{
    mqvpn_addr_pool_t pool;
    mqvpn_addr_pool_init(&pool, "10.0.0.0/24");
    mqvpn_addr_pool_init6(&pool, "fd00:abcd::/112");

    /* Server addr (offset=1) */
    struct in6_addr srv6;
    mqvpn_addr_pool_server_addr6(&pool, &srv6);
    char str[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &srv6, str, sizeof(str));
    ASSERT_EQ_STR(str, "fd00:abcd::1", "server v6 addr is ::1");

    /* Client offset=2 → fd00:abcd::2 */
    struct in6_addr cli6;
    mqvpn_addr_pool_get6(&pool, 2, &cli6);
    inet_ntop(AF_INET6, &cli6, str, sizeof(str));
    ASSERT_EQ_STR(str, "fd00:abcd::2", "offset 2 → ::2");

    /* Client offset=100 → fd00:abcd::64 */
    mqvpn_addr_pool_get6(&pool, 100, &cli6);
    inet_ntop(AF_INET6, &cli6, str, sizeof(str));
    ASSERT_EQ_STR(str, "fd00:abcd::64", "offset 100 → ::64");
}

static void
test_ipv6_pool_offset6(void)
{
    mqvpn_addr_pool_t pool;
    mqvpn_addr_pool_init(&pool, "10.0.0.0/24");
    mqvpn_addr_pool_init6(&pool, "fd00:abcd::/112");

    /* Round-trip: get6(offset) → offset6(addr) */
    struct in6_addr addr;
    mqvpn_addr_pool_get6(&pool, 42, &addr);
    uint32_t off = mqvpn_addr_pool_offset6(&pool, &addr);
    ASSERT_EQ_INT(off, 42, "offset6 round-trip for 42");

    mqvpn_addr_pool_get6(&pool, 1, &addr);
    off = mqvpn_addr_pool_offset6(&pool, &addr);
    ASSERT_EQ_INT(off, 1, "offset6 round-trip for 1 (server)");

    /* Out-of-range address → 0 */
    struct in6_addr bad;
    inet_pton(AF_INET6, "2001:db8::1", &bad);
    off = mqvpn_addr_pool_offset6(&pool, &bad);
    ASSERT_EQ_INT(off, 0, "out-of-range v6 addr → offset 0");
}

static void
test_ipv6_pool_init_bad_prefix(void)
{
    mqvpn_addr_pool_t pool;
    mqvpn_addr_pool_init(&pool, "10.0.0.0/24");

    /* Too small prefix */
    ASSERT_TRUE(mqvpn_addr_pool_init6(&pool, "fd00::/64") < 0, "/64 prefix rejected");

    /* Too large prefix */
    ASSERT_TRUE(mqvpn_addr_pool_init6(&pool, "fd00::/127") < 0, "/127 prefix rejected");

    /* No slash */
    ASSERT_TRUE(mqvpn_addr_pool_init6(&pool, "fd00::1") < 0, "no slash rejected");
}

static void
test_ipv6_pool_must_hold_v4_pool(void)
{
    /* Offsets 1..254 of a /24 are reused for IPv6: a /120 holds them, a
     * /121 (128 addresses) does not. */
    mqvpn_addr_pool_t pool;
    mqvpn_addr_pool_init(&pool, "10.0.0.0/24");
    ASSERT_EQ_INT(mqvpn_addr_pool_init6(&pool, "fd00::/120"), 0, "/120 holds a /24 pool");
    ASSERT_TRUE(mqvpn_addr_pool_init6(&pool, "fd00::/121") < 0,
                "/121 rejected for a /24");
    ASSERT_TRUE(mqvpn_addr_pool_init6(&pool, "fd00::/126") < 0,
                "/126 rejected for a /24");

    /* A small IPv4 pool fits a small IPv6 prefix: a /29 hands out 1..6. */
    mqvpn_addr_pool_init(&pool, "10.0.0.0/29");
    ASSERT_EQ_INT(mqvpn_addr_pool_init6(&pool, "fd00::/125"), 0, "/125 holds a /29 pool");

    /* A base whose low 32 bits are near the top would wrap: offset 32 of
     * fd00::ffff:fff0 came out as fd00::10. */
    mqvpn_addr_pool_init(&pool, "10.0.0.0/24");
    ASSERT_TRUE(mqvpn_addr_pool_init6(&pool, "fd00::ffff:fff0/96") < 0,
                "base that wraps the low 32 bits rejected");
    ASSERT_EQ_INT(mqvpn_addr_pool_init6(&pool, "fd00::ffff:ff00/96"), 0,
                  "base with room for the pool accepted");
}

static void
test_ipv6_shared_offset(void)
{
    /* Verify IPv4 and IPv6 share the same offset */
    mqvpn_addr_pool_t pool;
    mqvpn_addr_pool_init(&pool, "10.0.0.0/24");
    mqvpn_addr_pool_init6(&pool, "fd00:abcd::/112");

    struct in_addr ip4;
    mqvpn_addr_pool_alloc(&pool, &ip4); /* .2 → offset 2 */
    uint32_t off4 = ntohl(ip4.s_addr) - ntohl(pool.base.s_addr);

    struct in6_addr ip6;
    mqvpn_addr_pool_get6(&pool, off4, &ip6);
    uint32_t off6 = mqvpn_addr_pool_offset6(&pool, &ip6);
    ASSERT_EQ_INT(off4, off6, "IPv4 and IPv6 share same offset");
}

static void
test_ipv6_pool_exhaustion_shared(void)
{
    /* IPv6 pool shares offsets with IPv4; exhaust IPv4 and verify v6 works
     * for all allocated offsets */
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "10.0.0.0/28"), 0,
                  "v4 pool init /28 for v6 exhaustion test");
    ASSERT_EQ_INT(mqvpn_addr_pool_init6(&pool, "fd00:1234::/112"), 0,
                  "v6 pool init for exhaustion test");

    /* Allocate all 13 client IPs (.2-.14) */
    struct in_addr ips[13];
    int count = 0;
    for (int i = 0; i < 13; i++) {
        if (mqvpn_addr_pool_alloc(&pool, &ips[i]) == 0) count++;
    }
    ASSERT_EQ_INT(count, 13, "all 13 v4 IPs allocated");

    /* Pool exhausted */
    struct in_addr extra;
    ASSERT_TRUE(mqvpn_addr_pool_alloc(&pool, &extra) < 0, "v4 pool exhausted");

    /* Verify every IPv4 offset has a corresponding valid IPv6 address */
    for (int i = 0; i < 13; i++) {
        uint32_t off = ntohl(ips[i].s_addr) - ntohl(pool.base.s_addr);
        struct in6_addr addr6;
        mqvpn_addr_pool_get6(&pool, off, &addr6);
        uint32_t off_back = mqvpn_addr_pool_offset6(&pool, &addr6);
        ASSERT_EQ_INT(off, off_back, "v6 offset round-trip at exhaustion");
    }
}

static void
test_ipv6_release_realloc_shared(void)
{
    /* Release IPv4, realloc, verify IPv6 offset is correct for new alloc */
    mqvpn_addr_pool_t pool;
    mqvpn_addr_pool_init(&pool, "10.0.0.0/24");
    mqvpn_addr_pool_init6(&pool, "fd00:abcd::/112");

    struct in_addr ip1, ip2;
    mqvpn_addr_pool_alloc(&pool, &ip1);
    mqvpn_addr_pool_alloc(&pool, &ip2);

    uint32_t off1 = ntohl(ip1.s_addr) - ntohl(pool.base.s_addr);
    struct in6_addr ip6_before;
    mqvpn_addr_pool_get6(&pool, off1, &ip6_before);

    /* Release ip1 */
    mqvpn_addr_pool_release(&pool, &ip1);

    /* Realloc — should get ip1's offset back */
    struct in_addr ip3;
    ASSERT_EQ_INT(mqvpn_addr_pool_alloc(&pool, &ip3), 0, "realloc after release");
    uint32_t off3 = ntohl(ip3.s_addr) - ntohl(pool.base.s_addr);

    /* ip3 should reuse ip1's offset (it's the only one free below next) */
    struct in6_addr ip6_after;
    mqvpn_addr_pool_get6(&pool, off3, &ip6_after);
    uint32_t off6_after = mqvpn_addr_pool_offset6(&pool, &ip6_after);
    ASSERT_EQ_INT(off3, off6_after, "v6 offset correct after v4 realloc");
}

static void
test_ipv6_pool_init_prefix_boundaries(void)
{
    mqvpn_addr_pool_t pool;
    mqvpn_addr_pool_init(&pool, "10.0.0.0/24");

    /* /95 → rejected (below [96,126]) */
    ASSERT_TRUE(mqvpn_addr_pool_init6(&pool, "fd00::/95") < 0, "/95 prefix rejected");

    /* /96 → accepted (lower bound) */
    ASSERT_EQ_INT(mqvpn_addr_pool_init6(&pool, "fd00::/96"), 0, "/96 prefix accepted");

    /* Reset has_v6 for next test */
    pool.has_v6 = 0;

    /* /126 → accepted (upper bound), with an IPv4 pool it can hold: a /30
     * hands out offsets 1..2. */
    mqvpn_addr_pool_init(&pool, "10.0.0.0/30");
    ASSERT_EQ_INT(mqvpn_addr_pool_init6(&pool, "fd00:abcd::/126"), 0,
                  "/126 prefix accepted");

    pool.has_v6 = 0;

    /* /127 → rejected (above [96,126]) */
    ASSERT_TRUE(mqvpn_addr_pool_init6(&pool, "fd00::/127") < 0, "/127 prefix rejected");
    /* /128 → rejected */
    ASSERT_TRUE(mqvpn_addr_pool_init6(&pool, "fd00::/128") < 0, "/128 prefix rejected");
}

static void
test_ipv6_pool_init_bad_addr(void)
{
    mqvpn_addr_pool_t pool;
    mqvpn_addr_pool_init(&pool, "10.0.0.0/24");

    /* Invalid IPv6 address */
    ASSERT_TRUE(mqvpn_addr_pool_init6(&pool, "not::valid::addr/112") < 0,
                "bad v6 addr rejected");

    /* IPv4 address with v6 prefix */
    ASSERT_TRUE(mqvpn_addr_pool_init6(&pool, "10.0.0.0/112") < 0,
                "v4 addr in v6 pool rejected");

    /* Empty prefix */
    ASSERT_TRUE(mqvpn_addr_pool_init6(&pool, "fd00:abcd::/") < 0,
                "empty v6 prefix rejected");

    /* Non-numeric prefix */
    ASSERT_TRUE(mqvpn_addr_pool_init6(&pool, "fd00:abcd::/abc") < 0,
                "non-numeric v6 prefix rejected");
}

static void
test_ipv6_offset6_below_base(void)
{
    mqvpn_addr_pool_t pool;
    mqvpn_addr_pool_init(&pool, "10.0.0.0/24");
    mqvpn_addr_pool_init6(&pool, "fd00:abcd::100/112");

    /* Address below base (low 32 bits: base has 0x100, query has 0x50) */
    struct in6_addr below;
    inet_pton(AF_INET6, "fd00:abcd::50", &below);
    uint32_t off = mqvpn_addr_pool_offset6(&pool, &below);
    ASSERT_EQ_INT(off, 0, "v6 addr below base → offset 0");
}

static void
test_ipv6_get6_offset_zero(void)
{
    mqvpn_addr_pool_t pool;
    mqvpn_addr_pool_init(&pool, "10.0.0.0/24");
    mqvpn_addr_pool_init6(&pool, "fd00:abcd::/112");

    /* offset=0 → base address itself (network addr, not assigned) */
    struct in6_addr addr;
    mqvpn_addr_pool_get6(&pool, 0, &addr);
    char str[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &addr, str, sizeof(str));
    ASSERT_EQ_STR(str, "fd00:abcd::", "offset 0 → base v6 addr");

    uint32_t off = mqvpn_addr_pool_offset6(&pool, &addr);
    ASSERT_EQ_INT(off, 0, "base v6 addr → offset 0");
}

static void
test_ipv6_get6_large_offset(void)
{
    /* /96 prefix → up to 2^32 host addresses; test large offset */
    mqvpn_addr_pool_t pool;
    mqvpn_addr_pool_init(&pool, "172.16.0.0/16");
    mqvpn_addr_pool_init6(&pool, "fd00::/96");

    /* offset=254 (max for /24 v4 pool, but valid for /96 v6) */
    struct in6_addr addr;
    mqvpn_addr_pool_get6(&pool, 254, &addr);
    char str[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &addr, str, sizeof(str));
    ASSERT_EQ_STR(str, "fd00::fe", "offset 254 → ::fe");

    uint32_t off = mqvpn_addr_pool_offset6(&pool, &addr);
    ASSERT_EQ_INT(off, 254, "offset 254 round-trip");

    /* offset=65534 */
    mqvpn_addr_pool_get6(&pool, 65534, &addr);
    off = mqvpn_addr_pool_offset6(&pool, &addr);
    ASSERT_EQ_INT(off, 65534, "offset 65534 round-trip");
}

static void
test_pool_max_boundary(void)
{
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "10.0.0.0/24"), 0, "init /24");
    ASSERT_EQ_INT(pool.pool_size, 254, "/24 pool_size is 254");

    mqvpn_addr_pool_t pool16;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool16, "172.16.0.0/16"), 0, "init /16");
    ASSERT_EQ_INT(pool16.pool_size, 254, "/16 capped to 254");
}

static void
test_ipv6_large_offset_no_overflow(void)
{
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "10.0.0.0/24"), 0, "init v4");
    ASSERT_EQ_INT(mqvpn_addr_pool_init6(&pool, "fd00::/96"), 0, "init v6 /96");

    struct in6_addr addr;
    mqvpn_addr_pool_get6(&pool, 254, &addr);
    char str[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &addr, str, sizeof(str));
    ASSERT_EQ_STR(str, "fd00::fe", "offset 254 is fd00::fe");

    ASSERT_EQ_INT(addr.s6_addr[0], 0xfd, "prefix byte 0");
    ASSERT_EQ_INT(addr.s6_addr[1], 0x00, "prefix byte 1");
    for (int i = 2; i < 12; i++) {
        ASSERT_EQ_INT(addr.s6_addr[i], 0, "prefix byte zeroed");
    }
}

static void
test_cidr_non_aligned(void)
{
    /* Non-aligned base 10.0.0.5/24 — init succeeds, base stored as-is (no mask) */
    mqvpn_addr_pool_t pool;
    ASSERT_EQ_INT(mqvpn_addr_pool_init(&pool, "10.0.0.5/24"), 0, "init non-aligned CIDR");

    char base_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &pool.base, base_str, sizeof(base_str));
    ASSERT_EQ_STR(base_str, "10.0.0.5", "base stored as-is without masking");

    /* First alloc = base + 2 = 10.0.0.7 */
    struct in_addr ip;
    ASSERT_EQ_INT(mqvpn_addr_pool_alloc(&pool, &ip), 0, "alloc from non-aligned");
    uint32_t off = ntohl(ip.s_addr) - ntohl(pool.base.s_addr);
    ASSERT_EQ_INT(off, 2, "first alloc offset is 2");
}

static struct in_addr
ip4(const char *s)
{
    struct in_addr a;
    inet_pton(AF_INET, s, &a);
    return a;
}

static void
test_reserve_skipped_by_alloc(void)
{
    mqvpn_addr_pool_t pool;
    mqvpn_addr_pool_init(&pool, "10.0.0.0/29");
    struct in_addr r = ip4("10.0.0.2"), a;
    ASSERT_EQ_INT(mqvpn_addr_pool_reserve(&pool, &r), 0, "reserve .2");
    const char *want[] = {"10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"};
    for (int i = 0; i < 4; i++) {
        ASSERT_EQ_INT(mqvpn_addr_pool_alloc(&pool, &a), 0, "alloc around reservation");
        char str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &a, str, sizeof(str));
        ASSERT_EQ_STR(str, want[i], "alloc skips reserved .2");
    }
    ASSERT_TRUE(mqvpn_addr_pool_alloc(&pool, &a) < 0, "fifth alloc exhausted");
    ASSERT_EQ_INT(mqvpn_addr_pool_claim(&pool, &r), 0, "claim reserved");
    ASSERT_EQ_INT(mqvpn_addr_pool_claim(&pool, &r), -1, "claim already used");
    mqvpn_addr_pool_release(&pool, &r);
    ASSERT_EQ_INT(mqvpn_addr_pool_claim(&pool, &r), 0, "reservation outlives release");
}

static void
test_reserve_range(void)
{
    mqvpn_addr_pool_t pool;
    mqvpn_addr_pool_init(&pool, "10.0.0.0/29");
    const char *bad[] = {"0.0.0.0", "10.0.0.0", "10.0.0.1", "10.0.0.7", "10.0.1.2"};
    for (int i = 0; i < 5; i++) {
        struct in_addr b = ip4(bad[i]);
        ASSERT_EQ_INT(mqvpn_addr_pool_reserve(&pool, &b), -1, bad[i]);
    }
    struct in_addr r = ip4("10.0.0.4"), a;
    ASSERT_EQ_INT(mqvpn_addr_pool_reserve(&pool, &r), 0, "reserve .4");
    ASSERT_EQ_INT(mqvpn_addr_pool_reserve(&pool, &r), -1, "reserve twice");
    ASSERT_EQ_INT(mqvpn_addr_pool_offset(&pool, &r), 4, "offset .4");
    struct in_addr o1 = ip4("10.0.0.1"), o7 = ip4("10.0.0.7");
    ASSERT_EQ_INT(mqvpn_addr_pool_offset(&pool, &o1), 0, "offset .1");
    ASSERT_EQ_INT(mqvpn_addr_pool_offset(&pool, &o7), 0, "offset .7");
    mqvpn_addr_pool_unreserve(&pool, &r);
    ASSERT_EQ_INT(mqvpn_addr_pool_claim(&pool, &r), -1, "claim after unreserve");
    int seen = 0;
    for (int i = 0; i < 5; i++)
        if (mqvpn_addr_pool_alloc(&pool, &a) == 0 && a.s_addr == r.s_addr) seen = 1;
    ASSERT_TRUE(seen, "alloc can return unreserved .4");
}

static void
test_claim_unreserved(void)
{
    mqvpn_addr_pool_t pool;
    mqvpn_addr_pool_init(&pool, "10.0.0.0/29");
    struct in_addr a = ip4("10.0.0.3");
    ASSERT_EQ_INT(mqvpn_addr_pool_claim(&pool, &a), -1, "claim without reservation");
}

int
main(void)
{
    test_offset_calculation();
    test_offset_boundary();
    test_release_and_realloc();
    test_session_table_simulation();
    test_invalid_cidr_no_slash();
    test_invalid_cidr_bad_prefix();
    test_cidr_wrapping_base();
    test_invalid_cidr_bad_ip();
    test_invalid_cidr_empty_prefix();
    test_subnet_size_28();
    test_is_broadcast();
    test_subnet_size_16();
    test_release_outside_range();
    test_release_double_free();
    test_fragmented_allocation();
    test_server_addr();
    test_prefix_boundary_16();
    test_prefix_boundary_30();

    /* IPv6 pool tests */
    test_ipv6_pool_init();
    test_ipv6_pool_get6();
    test_ipv6_pool_offset6();
    test_ipv6_pool_init_bad_prefix();
    test_ipv6_pool_must_hold_v4_pool();
    test_ipv6_shared_offset();
    test_ipv6_pool_exhaustion_shared();
    test_ipv6_release_realloc_shared();
    test_ipv6_pool_init_prefix_boundaries();
    test_ipv6_pool_init_bad_addr();
    test_ipv6_offset6_below_base();
    test_ipv6_get6_offset_zero();
    test_ipv6_get6_large_offset();

    /* IP pool boundary tests */
    test_pool_max_boundary();
    test_ipv6_large_offset_no_overflow();
    test_cidr_non_aligned();

    /* Fixed-address reservations */
    test_reserve_skipped_by_alloc();
    test_reserve_range();
    test_claim_unreserved();

    printf("\n=== test_session: %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
