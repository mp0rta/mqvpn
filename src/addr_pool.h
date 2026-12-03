// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_ADDR_POOL_H
#define MQVPN_ADDR_POOL_H

#include <stdint.h>
#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#else
#  include <netinet/in.h>
#endif

#define MQVPN_ADDR_POOL_MAX 254 /* /24 = 254 usable hosts */

typedef struct {
    struct in_addr base; /* the CIDR's address as given, not masked (e.g. 10.0.0.0) */
    int prefix_len;      /* e.g. 24 */
    uint32_t pool_size;  /* number of usable addresses */
    uint32_t next;       /* next offset to try (starts at 2, .1=server) */
    uint8_t used[MQVPN_ADDR_POOL_MAX + 1];     /* 1-indexed bitmap */
    uint8_t reserved[MQVPN_ADDR_POOL_MAX + 1]; /* 1-indexed; fixed per-user addresses */

    /* IPv6 pool (optional, shares offsets with IPv4) */
    struct in6_addr base6;
    int prefix6;
    int has_v6;
} mqvpn_addr_pool_t;

/* Initialize pool from CIDR string (e.g. "10.0.0.0/24"). */
int mqvpn_addr_pool_init(mqvpn_addr_pool_t *pool, const char *cidr);

/* Initialize IPv6 pool from CIDR string (e.g. "fd00:abcd::/112").
 * Call after mqvpn_addr_pool_init(). Shares offsets with IPv4 pool. */
int mqvpn_addr_pool_init6(mqvpn_addr_pool_t *pool, const char *cidr6);

/* Allocate next available IP. Returns 0 on success, -1 if exhausted. */
int mqvpn_addr_pool_alloc(mqvpn_addr_pool_t *pool, struct in_addr *out);

/* Release a previously allocated IP back to the pool. */
void mqvpn_addr_pool_release(mqvpn_addr_pool_t *pool, const struct in_addr *addr);

/* Offset of addr when it is a client address of the pool (2..pool_size), else 0. */
uint32_t mqvpn_addr_pool_offset(const mqvpn_addr_pool_t *pool,
                                const struct in_addr *addr);

/* Mark a client address reserved: dynamic alloc never returns it. 0, or -1 when addr
 * is not a client address or is already reserved. Does not touch used[]. */
int mqvpn_addr_pool_reserve(mqvpn_addr_pool_t *pool, const struct in_addr *addr);
void mqvpn_addr_pool_unreserve(mqvpn_addr_pool_t *pool, const struct in_addr *addr);

/* Take a reserved, free address: 0, or -1 when not reserved or already used. */
int mqvpn_addr_pool_claim(mqvpn_addr_pool_t *pool, const struct in_addr *addr);

/* Get the server-side IP (.1) for this pool. */
void mqvpn_addr_pool_server_addr(const mqvpn_addr_pool_t *pool, struct in_addr *out);

/* 1 when addr is the broadcast { <prefix>, -1 } or network { <prefix>, 0 }
 * address of the pool's subnet, both broadcasts per RFC 1812 4.2.3.1.
 * With a non-aligned base the pool can hand one out (10.0.0.5/24 gives out
 * 10.0.0.255); it is still what the kernel treats as broadcast on the TUN. */
int mqvpn_addr_pool_is_broadcast(const mqvpn_addr_pool_t *pool,
                                 const struct in_addr *addr);

/* Compute IPv6 address from a pool offset (same offset used for IPv4). */
void mqvpn_addr_pool_get6(const mqvpn_addr_pool_t *pool, uint32_t offset,
                          struct in6_addr *out);

/* Get the server-side IPv6 address (offset=1). */
void mqvpn_addr_pool_server_addr6(const mqvpn_addr_pool_t *pool, struct in6_addr *out);

/* Compute offset from an IPv6 address. Returns 0 if out of range. */
uint32_t mqvpn_addr_pool_offset6(const mqvpn_addr_pool_t *pool,
                                 const struct in6_addr *addr);

#endif /* MQVPN_ADDR_POOL_H */
