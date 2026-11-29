// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_killswitch_rules_linux.c — PATH-stub integration tests for the Linux
 * iptables/ip6tables kill switch (src/platform/linux/killswitch.c), driven
 * end to end against fake `iptables`/`ip6tables` on PATH (see
 * tests/fake_cmd.h). Linux port of test_killswitch_rules_darwin.c.
 *
 * The two OUTPUT rules are pinned to the FULL logged line including the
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
 * two OUTPUT rules. */
static void
tagged(char *buf, const char *prefix)
{
    snprintf(buf, NEEDLE_MAX, "%s|-m|comment|--comment|%s", prefix, g_tag);
}

static void
setup_fixture(fake_cmd_env_t *e)
{
    fake_cmd_install(e, "iptables", ":");
    fake_cmd_install(e, "ip6tables", ":");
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

/* Builds the tagged OUTPUT jump ("-I" or "-D") to the chain. */
static void
output_jump(char *buf, const char *ipt, const char *op)
{
    char prefix[NEEDLE_MAX / 2];
    snprintf(prefix, sizeof(prefix), "%s|%s|OUTPUT|-j|%s", ipt, op, g_chain);
    tagged(buf, prefix);
}

/* One family's install: chain, its ACCEPTs, then the jump, the DROP last. */
static void
assert_family_installed(const char *log, const char *ipt, const char *server_rule,
                        const char *tag)
{
    char n[5][NEEDLE_MAX], drop[NEEDLE_MAX / 2];
    const char *seq[5];
    int k = 0;
    on_chain(n[k], ipt, "-N", "");
    seq[k] = n[k], k++;
    on_chain(n[k], ipt, "-A", "|-o|lo|-j|ACCEPT");
    seq[k] = n[k], k++;
    if (server_rule) {
        on_chain(n[k], ipt, "-A", server_rule);
        seq[k] = n[k], k++;
    }
    output_jump(n[k], ipt, "-I");
    seq[k] = n[k], k++;
    snprintf(drop, sizeof(drop), "%s|-A|OUTPUT|-j|DROP", ipt);
    tagged(n[k], drop);
    seq[k] = n[k], k++;
    assert_log_order(log, seq, k, tag);
}

/* One family's removal: both OUTPUT rules, then the chain. */
static void
assert_family_removed(const char *log, const char *ipt, const char *tag)
{
    char n[4][NEEDLE_MAX], drop[NEEDLE_MAX / 2];
    snprintf(drop, sizeof(drop), "%s|-D|OUTPUT|-j|DROP", ipt);
    tagged(n[0], drop);
    output_jump(n[1], ipt, "-D");
    on_chain(n[2], ipt, "-F", "");
    on_chain(n[3], ipt, "-X", "");
    const char *seq[] = {n[0], n[1], n[2], n[3]};
    assert_log_order(log, seq, 4, tag);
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
    ASSERT_TRUE(strstr(log, "OUTPUT") == NULL, "TUN up leaves OUTPUT alone");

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

    fake_cmd_set_fail_substr("|-I|");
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
    fake_cmd_set_fail_substr("iptables|-A|OUTPUT|-j|DROP");
    init_ctx_v4(&p);
    ASSERT_EQ_INT(setup_killswitch(&p), -1, "iptables failure rc");
    ASSERT_EQ_INT(p.killswitch_active, 0, "iptables failure ends inactive");
    fake_cmd_read_log(e, log, sizeof(log));
    assert_family_removed(log, "iptables", "iptables failure: undone");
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
    assert_family_removed(log, "iptables", "ip6tables failure: iptables undone");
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

    fake_cmd_env_cleanup(&e);

    printf("\n=== test_killswitch_rules_linux: %d passed, %d failed ===\n", g_pass,
           g_fail);
    return g_fail ? 1 : 0;
}
