// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * dns.h — DNS resolv.conf management for mqvpn client
 *
 * Backs up the original /etc/resolv.conf and writes a new one
 * with the VPN's DNS servers. Restores on cleanup.
 */
#ifndef MQVPN_DNS_H
#define MQVPN_DNS_H

#include <netinet/in.h>

#define MQVPN_DNS_MAX_SERVERS 4

typedef struct {
    char servers[MQVPN_DNS_MAX_SERVERS][64];
    int n_servers;
    int active;              /* 1 if DNS is currently overridden */
    int lock_fd;             /* flock fd, -1 if not held */
    int use_resolvectl;      /* 1 = use resolvectl, 0 = resolv.conf */
    char tun_name[16];       /* TUN interface name for resolvectl */
    const char *resolv_path; /* default: /etc/resolv.conf */
    const char *backup_path; /* default: /etc/resolv.conf.mqvpn.bak */
    const char *lock_path;   /* macOS: /var/run/mqvpn-dns.lock. Linux locks backup_path */
    int restore_failed;      /* Linux: the last restore left resolv.conf overridden */
} mqvpn_dns_t;

/* Initialize with defaults */
void mqvpn_dns_init(mqvpn_dns_t *dns);

/* Add a DNS server address. Returns 0 on success, -1 if full. */
int mqvpn_dns_add_server(mqvpn_dns_t *dns, const char *addr);

/* Apply DNS override: backup resolv.conf, write new one. Returns 0 on success. */
int mqvpn_dns_apply(mqvpn_dns_t *dns);

/* Restore original resolv.conf from backup. */
void mqvpn_dns_restore(mqvpn_dns_t *dns);

/* Whether a backup file exists. On its own this does not mean a crash. */
int mqvpn_dns_has_stale_backup(const mqvpn_dns_t *dns);

/* Startup recovery: undo the override an earlier run died with. A no-op
 * unless that is what is on disk and no running instance owns it. */
void mqvpn_dns_restore_stale(mqvpn_dns_t *dns);

/* Darwin backup-file line helpers (darwin/dns.c; non-static for unit tests).
 * Format: "<service>\t<server1> <server2> ...\n"; value "Empty" = unset. */
int mqvpn_dns_backup_format_line(char *buf, size_t buflen, const char *service,
                                 const char *servers);
int mqvpn_dns_backup_parse_line(const char *line, char *service, size_t svc_len,
                                char *servers, size_t srv_len);

/* Resolve a hostname or IP literal to a sockaddr_storage.
 * Tries IPv4 literal, then IPv6 literal, then getaddrinfo(AF_UNSPEC).
 * On success: *out is filled as sockaddr_in or sockaddr_in6,
 *             *out_len is set to the correct sockaddr size.
 * Returns 0 on success, -1 on failure. */
int mqvpn_resolve_host(const char *host, struct sockaddr_storage *out,
                       socklen_t *out_len);

/* Set port on a sockaddr_storage (works for AF_INET and AF_INET6). */
void mqvpn_sa_set_port(struct sockaddr_storage *ss, uint16_t port);

/* Format address from sockaddr_storage into buf. Returns buf, or NULL on error. */
const char *mqvpn_sa_ntop(const struct sockaddr_storage *ss, char *buf, size_t buflen);

/* Return host prefix length: 32 for IPv4, 128 for IPv6, 0 for unknown. */
int mqvpn_sa_host_prefix(const struct sockaddr_storage *ss);

#endif /* MQVPN_DNS_H */
