// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "addr_pool.h"
#include "log.h"

#include <string.h>
#include <stdlib.h>
#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#else
#  include <arpa/inet.h>
#endif

int
mqvpn_addr_pool_init(mqvpn_addr_pool_t *pool, const char *cidr)
{
    memset(pool, 0, sizeof(*pool));

    /* Parse "10.0.0.0/24" */
    char buf[32];
    strncpy(buf, cidr, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *slash = strchr(buf, '/');
    if (!slash) {
        LOG_ERR("addr_pool: invalid CIDR: %s", cidr);
        return -1;
    }
    *slash = '\0';
    char *endptr;
    long plen = strtol(slash + 1, &endptr, 10);
    if (endptr == slash + 1 || *endptr != '\0' || plen < 0 || plen > 32) {
        LOG_ERR("addr_pool: invalid prefix length in CIDR: %s", cidr);
        return -1;
    }
    pool->prefix_len = (int)plen;

    if (inet_pton(AF_INET, buf, &pool->base) != 1) {
        LOG_ERR("addr_pool: invalid address: %s", buf);
        return -1;
    }

    if (pool->prefix_len < 16 || pool->prefix_len > 30) {
        LOG_ERR("addr_pool: prefix length %d out of range [16,30]", pool->prefix_len);
        return -1;
    }

    uint32_t host_bits = 32 - pool->prefix_len;
    uint32_t total_hosts = (1U << host_bits) - 2; /* exclude network and broadcast */
    pool->pool_size =
        total_hosts > MQVPN_ADDR_POOL_MAX ? MQVPN_ADDR_POOL_MAX : total_hosts;
    pool->next = 2; /* .1 is reserved for server */

    /* Reject a pool whose highest handed-out address (base + pool_size) would
     * wrap past 255.255.255.255: a wrapped allocation can yield 0.0.0.0 —
     * which defeats every "assigned_ip.s_addr != 0" liveness check in the
     * server — and mqvpn_addr_pool_release's underflow guard can never
     * release a wrapped address. Non-aligned but non-wrapping bases stay
     * accepted (pinned by test_cidr_non_aligned). */
    uint32_t base_h = ntohl(pool->base.s_addr);
    if (base_h + pool->pool_size < base_h) {
        LOG_ERR("addr_pool: %s wraps past 255.255.255.255", cidr);
        return -1;
    }

    LOG_INF("addr_pool: %s, %u addresses available", cidr, pool->pool_size - 1);
    return 0;
}

int
mqvpn_addr_pool_alloc(mqvpn_addr_pool_t *pool, struct in_addr *out)
{
    /* Linear scan starting from pool->next */
    for (uint32_t i = 0; i < pool->pool_size; i++) {
        uint32_t off = ((pool->next - 1 + i) % pool->pool_size) + 1;
        /* skip offset 1 (server) */
        if (off == 1) continue;

        if (!pool->used[off] && !pool->reserved[off]) {
            pool->used[off] = 1;
            pool->next = off + 1;
            uint32_t base_h = ntohl(pool->base.s_addr);
            out->s_addr = htonl(base_h + off);
            char str[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, out, str, sizeof(str));
            LOG_INF("addr_pool: allocated %s", str);
            return 0;
        }
    }

    LOG_ERR("addr_pool: exhausted");
    return -1;
}

void
mqvpn_addr_pool_release(mqvpn_addr_pool_t *pool, const struct in_addr *addr)
{
    uint32_t base_h = ntohl(pool->base.s_addr);
    uint32_t addr_h = ntohl(addr->s_addr);
    if (addr_h < base_h) {
        LOG_WRN("addr_pool: release underflow: addr outside pool range");
        return;
    }
    uint32_t off = addr_h - base_h;

    if (off >= 1 && off <= pool->pool_size) {
        pool->used[off] = 0;
        char str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, addr, str, sizeof(str));
        LOG_INF("addr_pool: released %s", str);
    }
}

uint32_t
mqvpn_addr_pool_offset(const mqvpn_addr_pool_t *pool, const struct in_addr *addr)
{
    uint32_t base_h = ntohl(pool->base.s_addr);
    uint32_t addr_h = ntohl(addr->s_addr);
    if (addr_h < base_h) return 0;
    uint32_t off = addr_h - base_h;
    return (off >= 2 && off <= pool->pool_size) ? off : 0;
}

int
mqvpn_addr_pool_reserve(mqvpn_addr_pool_t *pool, const struct in_addr *addr)
{
    uint32_t off = mqvpn_addr_pool_offset(pool, addr);
    if (off == 0 || pool->reserved[off]) return -1;
    pool->reserved[off] = 1;
    return 0;
}

void
mqvpn_addr_pool_unreserve(mqvpn_addr_pool_t *pool, const struct in_addr *addr)
{
    uint32_t off = mqvpn_addr_pool_offset(pool, addr);
    if (off) pool->reserved[off] = 0;
}

int
mqvpn_addr_pool_claim(mqvpn_addr_pool_t *pool, const struct in_addr *addr)
{
    uint32_t off = mqvpn_addr_pool_offset(pool, addr);
    if (off == 0 || !pool->reserved[off] || pool->used[off]) return -1;
    pool->used[off] = 1;
    return 0;
}

void
mqvpn_addr_pool_server_addr(const mqvpn_addr_pool_t *pool, struct in_addr *out)
{
    uint32_t base_h = ntohl(pool->base.s_addr);
    out->s_addr = htonl(base_h + 1);
}

int
mqvpn_addr_pool_is_broadcast(const mqvpn_addr_pool_t *pool, const struct in_addr *addr)
{
    uint32_t host_mask = (1U << (32 - pool->prefix_len)) - 1; /* prefix_len 16..30 */
    uint32_t addr_h = ntohl(addr->s_addr);
    if ((addr_h & ~host_mask) != (ntohl(pool->base.s_addr) & ~host_mask)) return 0;
    return (addr_h & host_mask) == 0 || (addr_h & host_mask) == host_mask;
}

/* ---- IPv6 pool (shares offsets with IPv4) ---- */

int
mqvpn_addr_pool_init6(mqvpn_addr_pool_t *pool, const char *cidr6)
{
    char buf[64];
    strncpy(buf, cidr6, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *slash = strchr(buf, '/');
    if (!slash) {
        LOG_ERR("addr_pool6: invalid CIDR: %s", cidr6);
        return -1;
    }
    *slash = '\0';
    char *endptr;
    long plen = strtol(slash + 1, &endptr, 10);
    if (endptr == slash + 1 || *endptr != '\0' || plen < 96 || plen > 126) {
        LOG_ERR("addr_pool6: prefix length %ld out of range [96,126]", plen);
        return -1;
    }

    if (inet_pton(AF_INET6, buf, &pool->base6) != 1) {
        LOG_ERR("addr_pool6: invalid address: %s", buf);
        return -1;
    }

    /* Clients get the same offsets as in the IPv4 pool, up to pool_size,
     * added to the low 32 bits of the base (mqvpn_addr_pool_get6). Reject a
     * prefix those offsets would leave, as the IPv4 pool rejects a wrap:
     * clients would be handed addresses outside Subnet6, or, past the top
     * of the low 32 bits, addresses wrapped back to the start of it. */
    uint32_t low;
    memcpy(&low, &pool->base6.s6_addr[12], sizeof(low));
    low = ntohl(low);
    uint32_t host_bits = 128 - (uint32_t)plen;
    uint64_t host_mask = host_bits >= 32 ? 0xffffffffULL : (1ULL << host_bits) - 1;
    if ((uint64_t)(low & host_mask) + pool->pool_size > host_mask) {
        LOG_ERR("addr_pool6: %s cannot hold the %u addresses of the IPv4 pool", cidr6,
                pool->pool_size);
        return -1;
    }

    pool->prefix6 = (int)plen;
    pool->has_v6 = 1;

    char v6str[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &pool->base6, v6str, sizeof(v6str));
    LOG_INF("addr_pool6: %s/%d (sharing IPv4 offsets)", v6str, pool->prefix6);
    return 0;
}

void
mqvpn_addr_pool_get6(const mqvpn_addr_pool_t *pool, uint32_t offset, struct in6_addr *out)
{
    memcpy(out, &pool->base6, sizeof(*out));
    /* Add offset to the low 32 bits (bytes 12-15) of the IPv6 address */
    uint32_t low;
    memcpy(&low, &out->s6_addr[12], sizeof(low));
    low = ntohl(low) + offset;
    low = htonl(low);
    memcpy(&out->s6_addr[12], &low, sizeof(low));
}

void
mqvpn_addr_pool_server_addr6(const mqvpn_addr_pool_t *pool, struct in6_addr *out)
{
    mqvpn_addr_pool_get6(pool, 1, out);
}

uint32_t
mqvpn_addr_pool_offset6(const mqvpn_addr_pool_t *pool, const struct in6_addr *addr)
{
    /* Verify the high 12 bytes match the base (valid for prefix >= /96) */
    if (memcmp(addr->s6_addr, pool->base6.s6_addr, 12) != 0) {
        return 0;
    }
    uint32_t addr_low, base_low;
    memcpy(&addr_low, &addr->s6_addr[12], sizeof(addr_low));
    memcpy(&base_low, &pool->base6.s6_addr[12], sizeof(base_low));
    addr_low = ntohl(addr_low);
    base_low = ntohl(base_low);
    if (addr_low < base_low) return 0;
    return addr_low - base_low;
}
