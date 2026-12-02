// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * killswitch.c — iptables/ip6tables kill switch for Linux
 *
 * Blocks what would leave the host outside the tunnel, from before the first
 * connect until the client exits. The tunnel being down is when it matters,
 * so nothing here follows the connection state; only the TUN's ACCEPT follows
 * the TUN device.
 *
 * Layout, the same in iptables and ip6tables (IPv6 is blocked whether or not
 * the tunnel carries it):
 *
 *   OUTPUT, first:  -j MQVPN-KS-<pid>       comment mqvpn-ks:<pid>
 *   MQVPN-KS-<pid>: -o <tun> -j ACCEPT      while the TUN exists
 *                   -o lo -j ACCEPT
 *                   -p udp -d <server> --dport <port> -j ACCEPT
 *                   ICMPv6 the link needs   ip6tables only
 *                   -j DROP
 *
 * Everything is decided inside the chain, so an ACCEPT that a host firewall
 * keeps further down OUTPUT cannot let traffic past the block, and removing
 * the kill switch is one rule plus flush-and-delete.
 *
 * The server ACCEPT (the server's address family only) deliberately has no
 * -o <iface> match: multipath egresses on every path interface, and a
 * reconnect may pick a different interface than the one discovered at
 * startup.
 */

#include "platform_internal.h"
#include "log.h"
#include "helper_proc.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char *const KS_IPV4 = "iptables";
static const char *const KS_IPV6 = "ip6tables";

/* Unlike ARP, IPv6 neighbour discovery passes through OUTPUT, and without it
 * the host cannot reach its router or an on-link server at all: router
 * solicitation, neighbour solicitation and advertisement, and the MLD
 * reports a snooping switch needs before it delivers solicitations to us
 * (RFC 4890 section 4.4.1). */
static const char *const KS_ICMP6_LINK[] = {"133", "135", "136", "131", "143"};

static int
run_iptables_cmd(const char *const argv[])
{
    return helper_run(argv, HELPER_OPTS_DEFAULT);
}

/* Remove one family's rule and chain. Every step is tried: this also undoes
 * a setup that stopped half way, and what a killed client with our pid left
 * behind. */
static void
ks_family_remove(const platform_ctx_t *p, const char *ipt)
{
    const char *jump[] = {ipt,  "-D",      "OUTPUT",    "-j",          p->ks_chain,
                          "-m", "comment", "--comment", p->ks_comment, NULL};
    const char *flush[] = {ipt, "-F", p->ks_chain, NULL};
    const char *del[] = {ipt, "-X", p->ks_chain, NULL};
    (void)run_iptables_cmd(jump);
    (void)run_iptables_cmd(flush);
    (void)run_iptables_cmd(del);
}

/* Install one family's rules. The chain is complete, DROP included, before
 * OUTPUT jumps to it, so the client's own packets to the server are never
 * caught and nothing else passes in between. */
static int
ks_family_install(const platform_ctx_t *p, const char *ipt)
{
    int v6 = (ipt == KS_IPV6);
    int with_server = (v6 == (p->server_addr.ss_family == AF_INET6));
    char server[INET6_ADDRSTRLEN + 5], addr[INET6_ADDRSTRLEN], port[8];
    mqvpn_sa_ntop(&p->server_addr, addr, sizeof(addr));
    snprintf(server, sizeof(server), "%s/%d", addr,
             mqvpn_sa_host_prefix(&p->server_addr));
    snprintf(port, sizeof(port), "%d", p->server_port);

    const char *chain[] = {ipt, "-N", p->ks_chain, NULL};
    const char *lo[] = {ipt, "-A", p->ks_chain, "-o", "lo", "-j", "ACCEPT", NULL};
    const char *srv[] = {ipt,    "-A",      p->ks_chain, "-p", "udp",    "-d",
                         server, "--dport", port,        "-j", "ACCEPT", NULL};
    const char *drop[] = {ipt, "-A", p->ks_chain, "-j", "DROP", NULL};
    const char *jump[] = {ipt,  "-I",      "OUTPUT",    "-j",          p->ks_chain,
                          "-m", "comment", "--comment", p->ks_comment, NULL};

    ks_family_remove(p, ipt); /* -N fails on a chain left by an earlier run */
    int ok = run_iptables_cmd(chain) == 0 && run_iptables_cmd(lo) == 0 &&
             (!with_server || run_iptables_cmd(srv) == 0);
    for (size_t i = 0; ok && v6 && i < sizeof(KS_ICMP6_LINK) / sizeof(*KS_ICMP6_LINK);
         i++) {
        const char *icmp[] = {ipt,
                              "-A",
                              p->ks_chain,
                              "-p",
                              "ipv6-icmp",
                              "--icmpv6-type",
                              KS_ICMP6_LINK[i],
                              "-j",
                              "ACCEPT",
                              NULL};
        ok = run_iptables_cmd(icmp) == 0;
    }
    if (ok && run_iptables_cmd(drop) == 0 && run_iptables_cmd(jump) == 0) return 0;
    ks_family_remove(p, ipt);
    return -1;
}

/* A kernel without IPv6 has no ip6tables to set up and nothing to block. */
static int
host_has_ipv6(void)
{
    return access("/proc/net/if_inet6", F_OK) == 0;
}

int
setup_killswitch(platform_ctx_t *p)
{
    if (!p->killswitch_enabled || p->killswitch_active) return 0;

    snprintf(p->ks_comment, sizeof(p->ks_comment), "mqvpn-ks:%d", (int)getpid());
    snprintf(p->ks_chain, sizeof(p->ks_chain), "MQVPN-KS-%d", (int)getpid());
    int server_v6 = (p->server_addr.ss_family == AF_INET6);

    if (ks_family_install(p, KS_IPV4) < 0) {
        LOG_WRN("failed to set up iptables kill switch rules");
        return -1;
    }
    if (ks_family_install(p, KS_IPV6) == 0) {
        p->ks_v6_active = 1;
    } else if (server_v6 || host_has_ipv6()) {
        LOG_WRN("failed to set up ip6tables kill switch rules");
        ks_family_remove(p, KS_IPV4);
        return -1;
    }
    p->killswitch_active = 1;
    LOG_INF("kill switch enabled (comment=%s)", p->ks_comment);
    return 0;
}

/* Insert (op "-I") or delete (op "-D") the TUN's ACCEPT in one family. */
static int
ks_tun_rule(const platform_ctx_t *p, const char *ipt, const char *op)
{
    const char *rule[] = {ipt, op, p->ks_chain, "-o", p->ks_tun, "-j", "ACCEPT", NULL};
    return run_iptables_cmd(rule);
}

void
killswitch_disallow_tun(platform_ctx_t *p)
{
    if (!p->killswitch_active || p->ks_tun[0] == '\0') return;
    (void)ks_tun_rule(p, KS_IPV4, "-D");
    if (p->ks_v6_active) (void)ks_tun_rule(p, KS_IPV6, "-D");
    p->ks_tun[0] = '\0';
}

/* A firewall reload or a flush from outside takes the block with it. Each
 * tunnel-up checks for the jump and for the chain's DROP (a flush of the chain
 * alone leaves the jump) and puts the family back if either is gone. */
static int
ks_family_ensure(const platform_ctx_t *p, const char *ipt)
{
    const char *jump[] = {ipt,  "-C",      "OUTPUT",    "-j",          p->ks_chain,
                          "-m", "comment", "--comment", p->ks_comment, NULL};
    const char *drop[] = {ipt, "-C", p->ks_chain, "-j", "DROP", NULL};
    if (run_iptables_cmd(jump) == 0 && run_iptables_cmd(drop) == 0) return 0;
    LOG_WRN("%s kill switch rules are gone, installing them again", ipt);
    return ks_family_install(p, ipt);
}

int
killswitch_allow_tun(platform_ctx_t *p)
{
    if (!p->killswitch_active) return 0;
    killswitch_disallow_tun(p); /* a TUN that came back under another name */
    if (ks_family_ensure(p, KS_IPV4) < 0 ||
        (p->ks_v6_active && ks_family_ensure(p, KS_IPV6) < 0))
        return -1;

    snprintf(p->ks_tun, sizeof(p->ks_tun), "%s", p->tun.name);
    if (ks_tun_rule(p, KS_IPV4, "-I") < 0 ||
        (p->ks_v6_active && ks_tun_rule(p, KS_IPV6, "-I") < 0)) {
        LOG_WRN("failed to let the TUN through the kill switch");
        killswitch_disallow_tun(p);
        return -1;
    }
    return 0;
}

void
cleanup_killswitch(platform_ctx_t *p)
{
    if (!p->killswitch_active) return;

    ks_family_remove(p, KS_IPV4);
    if (p->ks_v6_active) ks_family_remove(p, KS_IPV6);
    p->ks_v6_active = 0;
    p->ks_tun[0] = '\0';
    p->killswitch_active = 0;
    LOG_INF("kill switch rules removed");
}
