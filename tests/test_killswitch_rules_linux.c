// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_killswitch_rules_linux.c — PATH-stub integration tests for the Linux
 * iptables/ip6tables kill switch (src/platform/linux/killswitch.c), driven
 * end to end against fake `iptables`/`ip6tables` on PATH (see
 * tests/fake_cmd.h). Linux port of test_killswitch_rules_darwin.c.
 *
 * The OUTPUT jump is pinned to the FULL logged line including the
 * PID-qualified comment tag, and the chain name carries the same pid: the
 * test runs setup_killswitch() in-process, so getpid() here equals the pid
 * production uses.
 */
#include "platform_internal.h"
#include "fake_cmd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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

#define ASSERT_TRUE(cond, msg)                   \
    do {                                         \
        if (cond) {                              \
            g_pass++;                            \
        } else {                                 \
            g_fail++;                            \
            fprintf(stderr, "FAIL [%s]\n", msg); \
        }                                        \
    } while (0)

/* Order-pinning assertion over the fake-cmd log; matching semantics live
 * in fake_cmd_log_order() (tests/fake_cmd.h). */
static void
assert_log_order(const char *log, const char *const *needles, int n, const char *tag)
{
    if (fake_cmd_log_order(log, needles, n, tag) == 0)
        g_pass++;
    else
        g_fail++;
}

/* "mqvpn-ks:<pid>" and "MQVPN-KS-<pid>" — match production's ks_comment and
 * ks_chain because the function under test runs in this very process. Filled
 * once in main(). */
static char g_tag[64];
static char g_chain[32];

#define NEEDLE_MAX 192

/* Builds "<prefix>|-m|comment|--comment|<tag>" — the full logged tail of the
 * OUTPUT jump. */
static void
tagged(char *buf, const char *prefix)
{
    snprintf(buf, NEEDLE_MAX, "%s|-m|comment|--comment|%s", prefix, g_tag);
}

static void
setup_fixture(fake_cmd_env_t *e)
{
    /* "-S <chain>" asks whether the chain is still there. It exits with
     * KS_FAKE_LIST_STATUS, by default 1: no such chain. */
    fake_cmd_install(e, "iptables",
                     "if [ \"$1\" = -S ]; then exit ${KS_FAKE_LIST_STATUS:-1}; fi");
    fake_cmd_install(e, "ip6tables",
                     "if [ \"$1\" = -S ]; then exit ${KS_FAKE_LIST_STATUS:-1}; fi");
}

static void
init_ctx_v4(platform_ctx_t *p)
{
    memset(p, 0, sizeof(*p));
    snprintf(p->tun.name, sizeof(p->tun.name), "mqvpn0");
    p->killswitch_enabled = 1;
    p->server_port = 51820;

    socklen_t out_len = 0;
    mqvpn_resolve_host("203.0.113.9", &p->server_addr, &out_len);
    p->server_addrlen = out_len;
    mqvpn_sa_set_port(&p->server_addr, 51820);
    /* server_ip_str stays empty on purpose: setup_routes() fills it, and the
     * kill switch is up before any route is. */
}

static void
init_ctx_v6(platform_ctx_t *p)
{
    memset(p, 0, sizeof(*p));
    snprintf(p->tun.name, sizeof(p->tun.name), "mqvpn0");
    p->killswitch_enabled = 1;
    p->server_port = 51820;

    socklen_t out_len = 0;
    mqvpn_resolve_host("2001:db8::9", &p->server_addr, &out_len);
    p->server_addrlen = out_len;
    mqvpn_sa_set_port(&p->server_addr, 51820);
}

/* Builds "<ipt>|<op>|MQVPN-KS-<pid><rest>" — a command on the chain. */
static void
on_chain(char *buf, const char *ipt, const char *op, const char *rest)
{
    snprintf(buf, NEEDLE_MAX, "%s|%s|%s%s", ipt, op, g_chain, rest);
}

/* Builds the tagged OUTPUT jump ("-I", "-C" or "-D") to the chain. */
static void
output_jump(char *buf, const char *ipt, const char *op)
{
    char prefix[NEEDLE_MAX / 2];
    snprintf(prefix, sizeof(prefix), "%s|%s|OUTPUT|-j|%s", ipt, op, g_chain);
    tagged(buf, prefix);
}

/* One family's install: leftovers out, then the chain with its ACCEPTs and
 * the DROP as its last rule, and only then the jump from OUTPUT. */
static void
assert_family_installed(const char *log, const char *ipt, const char *server_rule,
                        const char *tag)
{
    char n[8][NEEDLE_MAX];
    const char *seq[8];
    int k = 0;
    output_jump(n[k], ipt, "-D");
    seq[k] = n[k], k++;
    on_chain(n[k], ipt, "-N", "");
    seq[k] = n[k], k++;
    on_chain(n[k], ipt, "-A", "|-o|lo|-j|ACCEPT");
    seq[k] = n[k], k++;
    if (server_rule) {
        on_chain(n[k], ipt, "-A", server_rule);
        seq[k] = n[k], k++;
    }
    if (strcmp(ipt, "ip6tables") == 0) { /* neighbour discovery must pass */
        on_chain(n[k], ipt, "-A", "|-p|ipv6-icmp|--icmpv6-type|135|-j|ACCEPT");
        seq[k] = n[k], k++;
        on_chain(n[k], ipt, "-A", "|-p|ipv6-icmp|--icmpv6-type|136|-j|ACCEPT");
        seq[k] = n[k], k++;
    }
    on_chain(n[k], ipt, "-A", "|-j|DROP");
    seq[k] = n[k], k++;
    output_jump(n[k], ipt, "-I");
    seq[k] = n[k], k++;
    assert_log_order(log, seq, k, tag);
}

/* One family's removal: the OUTPUT jump, then the chain. */
static void
assert_family_removed(const char *log, const char *ipt, const char *tag)
{
    char n[3][NEEDLE_MAX];
    output_jump(n[0], ipt, "-D");
    on_chain(n[1], ipt, "-F", "");
    on_chain(n[2], ipt, "-X", "");
    const char *seq[] = {n[0], n[1], n[2]};
    assert_log_order(log, seq, 3, tag);
}

#define V4_SERVER_RULE "|-p|udp|-d|203.0.113.9/32|--dport|51820|-j|ACCEPT"
#define V6_SERVER_RULE "|-p|udp|-d|2001:db8::9/128|--dport|51820|-j|ACCEPT"

/* ================================================================
 * 1. v4 server: both families blocked, server ACCEPT in iptables only,
 *    no TUN rule yet; cleanup removes both
 * ================================================================ */
static void
test_v4_server(fake_cmd_env_t *e)
{
    fake_cmd_reset(e);
    platform_ctx_t p;
    init_ctx_v4(&p);

    ASSERT_EQ_INT(setup_killswitch(&p), 0, "v4 setup rc");
    ASSERT_EQ_INT(p.killswitch_active, 1, "v4 killswitch_active");
    ASSERT_EQ_INT(p.ks_v6_active, 1, "v4 server still blocks IPv6");
    ASSERT_TRUE(strcmp(p.ks_comment, g_tag) == 0, "comment is mqvpn-ks:<pid>");
    ASSERT_TRUE(strcmp(p.ks_chain, g_chain) == 0, "chain is MQVPN-KS-<pid>");

    char log[8192];
    fake_cmd_read_log(e, log, sizeof(log));
    assert_family_installed(log, "iptables", V4_SERVER_RULE, "v4 server: iptables");
    assert_family_installed(log, "ip6tables", NULL, "v4 server: ip6tables");
    char v6srv[NEEDLE_MAX];
    on_chain(v6srv, "ip6tables", "-A", "|-p|udp");
    ASSERT_TRUE(strstr(log, v6srv) == NULL, "v4 server ACCEPT is in iptables only");
    ASSERT_TRUE(strstr(log, "iptables|-A|OUTPUT") == NULL &&
                    strstr(log, "ip6tables|-A|OUTPUT") == NULL,
                "nothing is appended to OUTPUT");
    char v4icmp[NEEDLE_MAX];
    on_chain(v4icmp, "iptables", "-A", "|-p|ipv6-icmp");
    ASSERT_TRUE(strstr(log, v4icmp) == NULL, "ICMPv6 rules are in ip6tables only");
    ASSERT_TRUE(strstr(log, "|-o|mqvpn0|") == NULL, "no TUN rule before the TUN exists");

    fake_cmd_reset(e);
    cleanup_killswitch(&p);
    ASSERT_EQ_INT(p.killswitch_active, 0, "cleanup clears killswitch_active");
    fake_cmd_read_log(e, log, sizeof(log));
    assert_family_removed(log, "iptables", "cleanup: iptables");
    assert_family_removed(log, "ip6tables", "cleanup: ip6tables");
}

/* ================================================================
 * 2. v6 server: the server ACCEPT moves to ip6tables
 * ================================================================ */
static void
test_v6_server(fake_cmd_env_t *e)
{
    fake_cmd_reset(e);
    platform_ctx_t p;
    init_ctx_v6(&p);

    ASSERT_EQ_INT(setup_killswitch(&p), 0, "v6 setup rc");
    char log[8192];
    fake_cmd_read_log(e, log, sizeof(log));
    assert_family_installed(log, "iptables", NULL, "v6 server: iptables");
    assert_family_installed(log, "ip6tables", V6_SERVER_RULE, "v6 server: ip6tables");
    cleanup_killswitch(&p);
}

/* ================================================================
 * 3. the TUN's ACCEPT follows the TUN and nothing else moves
 * ================================================================ */
static void
test_tun_rule_follows_tun(fake_cmd_env_t *e)
{
    platform_ctx_t p;
    init_ctx_v4(&p);
    ASSERT_EQ_INT(setup_killswitch(&p), 0, "setup rc");

    char log[8192], a4[NEEDLE_MAX], a6[NEEDLE_MAX], d4[NEEDLE_MAX], d6[NEEDLE_MAX];
    on_chain(a4, "iptables", "-I", "|-o|mqvpn0|-j|ACCEPT");
    on_chain(a6, "ip6tables", "-I", "|-o|mqvpn0|-j|ACCEPT");
    on_chain(d4, "iptables", "-D", "|-o|mqvpn0|-j|ACCEPT");
    on_chain(d6, "ip6tables", "-D", "|-o|mqvpn0|-j|ACCEPT");

    fake_cmd_reset(e);
    ASSERT_EQ_INT(killswitch_allow_tun(&p), 0, "allow rc");
    fake_cmd_read_log(e, log, sizeof(log));
    const char *allow[] = {a4, a6};
    assert_log_order(log, allow, 2, "TUN up: one ACCEPT per family");
    ASSERT_TRUE(strstr(log, "|-N|") == NULL && strstr(log, "|-D|") == NULL,
                "TUN up with the rules in place installs nothing else");

    /* Only the chain flushed from outside: the jump is still there, the DROP
     * is not, and the family is put back all the same. */
    char c4[NEEDLE_MAX];
    on_chain(c4, "iptables", "-C", "|-j|DROP");
    killswitch_disallow_tun(&p);
    fake_cmd_reset(e);
    fake_cmd_set_fail_substr(c4);
    ASSERT_EQ_INT(killswitch_allow_tun(&p), 0, "allow after a chain flush rc");
    fake_cmd_clear_fail();
    fake_cmd_read_log(e, log, sizeof(log));
    assert_family_installed(log, "iptables", V4_SERVER_RULE, "chain flushed: back");
    ASSERT_TRUE(strstr(log, "ip6tables|-N") == NULL, "chain flushed: ip6tables intact");

    /* Rules flushed from outside (a firewall reload): the next tunnel-up
     * finds the jump gone and puts the family back before the TUN rule. */
    killswitch_disallow_tun(&p);
    fake_cmd_reset(e);
    fake_cmd_set_fail_substr("|-C|");
    ASSERT_EQ_INT(killswitch_allow_tun(&p), 0, "allow after a flush rc");
    fake_cmd_clear_fail();
    fake_cmd_read_log(e, log, sizeof(log));
    assert_family_installed(log, "iptables", V4_SERVER_RULE, "flushed: iptables back");
    assert_family_installed(log, "ip6tables", NULL, "flushed: ip6tables back");
    char j6[NEEDLE_MAX];
    output_jump(j6, "ip6tables", "-I");
    const char *back[] = {j6, a4, a6};
    assert_log_order(log, back, 3, "flushed: block back before the TUN rule");

    /* The tunnel drops (RECONNECTING): only the TUN rule goes. */
    fake_cmd_reset(e);
    killswitch_disallow_tun(&p);
    ASSERT_EQ_INT(p.killswitch_active, 1, "kill switch stays up without the TUN");
    fake_cmd_read_log(e, log, sizeof(log));
    const char *gone[] = {d4, d6};
    assert_log_order(log, gone, 2, "TUN down: its ACCEPT removed");
    ASSERT_TRUE(strstr(log, "OUTPUT") == NULL && strstr(log, "|-F|") == NULL,
                "TUN down leaves the block in place");

    fake_cmd_reset(e);
    killswitch_disallow_tun(&p);
    fake_cmd_read_log(e, log, sizeof(log));
    ASSERT_TRUE(log[0] == '\0', "a second TUN down runs no commands");

    /* A TUN that comes back under another name replaces the old rule. */
    ASSERT_EQ_INT(killswitch_allow_tun(&p), 0, "allow again rc");
    snprintf(p.tun.name, sizeof(p.tun.name), "mqvpn1");
    fake_cmd_reset(e);
    ASSERT_EQ_INT(killswitch_allow_tun(&p), 0, "allow renamed rc");
    fake_cmd_read_log(e, log, sizeof(log));
    char n4[NEEDLE_MAX];
    on_chain(n4, "iptables", "-I", "|-o|mqvpn1|-j|ACCEPT");
    const char *renamed[] = {d4, d6, n4};
    assert_log_order(log, renamed, 3, "renamed TUN: old rule out, new rule in");

    fake_cmd_set_fail_substr("|-o|mqvpn1|");
    ASSERT_EQ_INT(killswitch_allow_tun(&p), -1, "allow failure rc");
    ASSERT_EQ_INT(p.killswitch_active, 1, "a failed TUN rule keeps the block");
    fake_cmd_clear_fail();
    cleanup_killswitch(&p);
}

/* ================================================================
 * 4. a failing command undoes what was installed and reports -1
 * ================================================================ */
static void
test_setup_failure_undoes(fake_cmd_env_t *e)
{
    char log[8192];
    platform_ctx_t p;

    fake_cmd_reset(e);
    fake_cmd_set_fail_substr("iptables|-I|OUTPUT");
    init_ctx_v4(&p);
    ASSERT_EQ_INT(setup_killswitch(&p), -1, "iptables failure rc");
    ASSERT_EQ_INT(p.killswitch_active, 0, "iptables failure ends inactive");
    fake_cmd_read_log(e, log, sizeof(log));
    /* Installing starts with the same removal: look only past the command
     * that failed, or that first removal would satisfy the check. */
    const char *after = strstr(log, "iptables|-I|OUTPUT");
    ASSERT_TRUE(after != NULL, "iptables failure: the failing command ran");
    assert_family_removed(after ? after : "", "iptables", "iptables failure: undone");
    ASSERT_TRUE(strstr(log, "ip6tables|-N") == NULL,
                "iptables failure: ip6tables not started");
    fake_cmd_clear_fail();

    /* IPv6 left open is not a kill switch: with a v6 server, or on any host
     * that has IPv6, an ip6tables failure fails the whole setup. */
    fake_cmd_reset(e);
    fake_cmd_set_fail_substr("ip6tables|-N");
    init_ctx_v6(&p);
    ASSERT_EQ_INT(setup_killswitch(&p), -1, "ip6tables failure rc (v6 server)");
    ASSERT_EQ_INT(p.killswitch_active, 0, "ip6tables failure ends inactive");
    fake_cmd_read_log(e, log, sizeof(log));
    after = strstr(log, "ip6tables|-N");
    ASSERT_TRUE(after != NULL, "ip6tables failure: the failing command ran");
    assert_family_removed(after ? after : "", "ip6tables", "ip6tables failure: undone");
    assert_family_removed(after ? after : "", "iptables",
                          "ip6tables failure: iptables undone");
    fake_cmd_clear_fail();
}

/* ================================================================
 * 5. gating: disabled / already-active / inactive are no-ops
 * ================================================================ */
static void
test_gating_noops(fake_cmd_env_t *e)
{
    char log[8192];

    fake_cmd_reset(e);
    platform_ctx_t p;
    init_ctx_v4(&p);
    p.killswitch_enabled = 0;
    ASSERT_EQ_INT(setup_killswitch(&p), 0, "disabled setup rc");
    ASSERT_EQ_INT(killswitch_allow_tun(&p), 0, "disabled allow rc");
    killswitch_disallow_tun(&p);
    cleanup_killswitch(&p);
    fake_cmd_read_log(e, log, sizeof(log));
    ASSERT_TRUE(log[0] == '\0', "a disabled kill switch runs no commands");

    fake_cmd_reset(e);
    init_ctx_v4(&p);
    p.killswitch_active = 1; /* already set up */
    ASSERT_EQ_INT(setup_killswitch(&p), 0, "already-active setup rc");
    fake_cmd_read_log(e, log, sizeof(log));
    ASSERT_TRUE(log[0] == '\0', "already-active setup runs no commands");
}

/* ================================================================
 * 6. rules that survive their removal are reported, not called removed
 * ================================================================ */
static void
test_cleanup_reports_leftover(fake_cmd_env_t *e)
{
    fake_cmd_reset(e);
    platform_ctx_t p;
    init_ctx_v4(&p);
    ASSERT_EQ_INT(setup_killswitch(&p), 0, "leftover: setup rc");

    setenv("KS_FAKE_LIST_STATUS", "0", 1);
    cleanup_killswitch(&p);
    ASSERT_EQ_INT(p.killswitch_active, 1, "rules still in place keep killswitch_active");

    setenv("KS_FAKE_LIST_STATUS", "4", 1); /* could not list, e.g. the lock */
    cleanup_killswitch(&p);
    ASSERT_EQ_INT(p.killswitch_active, 1, "a listing that failed does not mean gone");

    unsetenv("KS_FAKE_LIST_STATUS");
    cleanup_killswitch(&p);
    ASSERT_EQ_INT(p.killswitch_active, 0, "a removal that worked clears it");
}

int
main(void)
{
    snprintf(g_tag, sizeof(g_tag), "mqvpn-ks:%d", (int)getpid());
    snprintf(g_chain, sizeof(g_chain), "MQVPN-KS-%d", (int)getpid());

    fake_cmd_env_t e;
    if (fake_cmd_env_init(&e) < 0) {
        fprintf(stderr, "fake_cmd_env_init failed\n");
        return 1;
    }
    setup_fixture(&e);

    test_v4_server(&e);
    test_v6_server(&e);
    test_tun_rule_follows_tun(&e);
    test_setup_failure_undoes(&e);
    test_gating_noops(&e);
    test_cleanup_reports_leftover(&e);

    fake_cmd_env_cleanup(&e);

    printf("\n=== test_killswitch_rules_linux: %d passed, %d failed ===\n", g_pass,
           g_fail);
    return g_fail ? 1 : 0;
}
