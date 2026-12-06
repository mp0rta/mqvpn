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

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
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
 * a setup that stopped half way. */
static void
ks_family_remove(const char *ipt, const char *ks_chain, const char *ks_comment)
{
    const char *jump[] = {ipt,  "-D",      "OUTPUT",    "-j",       ks_chain,
                          "-m", "comment", "--comment", ks_comment, NULL};
    const char *flush[] = {ipt, "-F", ks_chain, NULL};
    const char *del[] = {ipt, "-X", ks_chain, NULL};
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

    /* -N fails on a chain that a firewall reload left without its jump */
    ks_family_remove(ipt, p->ks_chain, p->ks_comment);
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
    ks_family_remove(ipt, p->ks_chain, p->ks_comment);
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
        ks_family_remove(KS_IPV4, p->ks_chain, p->ks_comment);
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

/* Whether one family's chain survived its removal. Only iptables saying
 * that there is no such chain (status 1) counts as gone: a listing that
 * could not run says nothing about the rules. */
static int
ks_family_left(const platform_ctx_t *p, const char *ipt)
{
    const char *list[] = {ipt, "-S", p->ks_chain, NULL};
    pid_t pid = helper_spawn(list, (helper_opts_t){.stdout_fd = -1, .discard_output = 1});
    int status = pid < 0 ? -1 : helper_wait_status(pid);
    if (status == 1) return 0;
    LOG_ERR("kill switch rules %s; remove them with: %s -D OUTPUT -j %s -m comment "
            "--comment %s; %s -F %s; %s -X %s",
            status == 0 ? "could not be removed and still block traffic"
                        : "could not be checked and may still block traffic",
            ipt, p->ks_chain, p->ks_comment, ipt, p->ks_chain, ipt, p->ks_chain);
    return 1;
}

void
cleanup_killswitch(platform_ctx_t *p)
{
    if (!p->killswitch_active) return;

    ks_family_remove(KS_IPV4, p->ks_chain, p->ks_comment);
    if (p->ks_v6_active) ks_family_remove(KS_IPV6, p->ks_chain, p->ks_comment);
    /* The removal commands also fail when a firewall reload already took the
     * rules, so what counts is whether the chain is still there. While it
     * is, killswitch_active stays set: the caller reads it as the failure. */
    int left = ks_family_left(p, KS_IPV4);
    if (p->ks_v6_active && ks_family_left(p, KS_IPV6)) left = 1;
    if (left) return;
    p->ks_v6_active = 0;
    p->ks_tun[0] = '\0';
    p->killswitch_active = 0;
    LOG_INF("kill switch rules removed");
}

/* Whether the process that set up MQVPN-KS-<pid> is still there. Any live
 * process with that pid counts, whatever its name: taking down a live kill
 * switch lets traffic out, leaving a dead one only keeps the host blocked.
 * shortcut: a pid reused by another program, or a killed client its parent
 * has not reaped, keeps the leftover; it goes at the first start after that
 * process ends. */
static int
ks_owner_running(pid_t pid)
{
    if (pid == getpid()) return 0; /* we have not set ours up yet */
    return kill(pid, 0) == 0 || errno != ESRCH;
}

static void
ks_family_remove_stale(const char *ipt)
{
    int fds[2];
    if (pipe(fds) < 0) return;
    const char *const argv[] = {ipt, "-S", NULL};
    pid_t helper = helper_spawn(argv, (helper_opts_t){.stdout_fd = fds[1]});
    close(fds[1]);
    FILE *out = helper < 0 ? NULL : fdopen(fds[0], "r");
    if (!out) {
        close(fds[0]);
        if (helper >= 0) (void)helper_wait(helper);
        return;
    }

    /* Collected first and removed after the listing ends: iptables-legacy
     * holds the xtables lock while it lists.
     * shortcut: 16 leftover chains per start, the rest go at the next one. */
    long stale[16];
    size_t n_stale = 0, cap = 0;
    char *line = NULL;
    while (getline(&line, &cap, out) >= 0) {
        long pid;
        int end = 0;
        /* Only names this code writes: a positive pid and nothing after. */
        if (sscanf(line, "-N MQVPN-KS-%ld%n", &pid, &end) != 1 || line[end] != '\n' ||
            pid <= 0 || pid != (pid_t)pid)
            continue;
        if (ks_owner_running((pid_t)pid))
            LOG_WRN("%s: kill switch MQVPN-KS-%ld is kept, pid %ld is running; it "
                    "blocks what leaves outside that client's tunnel",
                    ipt, pid, pid);
        else if (n_stale < sizeof(stale) / sizeof(*stale))
            stale[n_stale++] = pid;
    }
    free(line);
    fclose(out);
    (void)helper_wait(helper);

    for (size_t i = 0; i < n_stale; i++) {
        char chain[32], comment[64];
        snprintf(chain, sizeof(chain), "MQVPN-KS-%ld", stale[i]);
        snprintf(comment, sizeof(comment), "mqvpn-ks:%ld", stale[i]);
        LOG_WRN("%s: kill switch %s was left by a client that is gone, removing it", ipt,
                chain);
        ks_family_remove(ipt, chain, comment);
    }
}

/* Startup recovery, before this run sends anything. A client that was killed
 * leaves its kill switch in place, and with it the block: the next client
 * could reach the same server through it, but not resolve a name or reach
 * another server, and the leftover would outlive that client too. Runs
 * whether or not this run has a kill switch of its own. */
void
killswitch_remove_stale(void)
{
    ks_family_remove_stale(KS_IPV4);
    if (host_has_ipv6()) ks_family_remove_stale(KS_IPV6);
}
