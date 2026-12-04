// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_server.c - libmqvpn server API lifecycle tests (M1-5)
 *
 * Tests per impl_plan:
 *   test_server_lifecycle:
 *     - server_new(config, callbacks) → handle
 *     - server_start() → MQVPN_OK
 *     - server_tick() → MQVPN_OK
 *     - server_get_interest() → valid values
 *     - server_destroy() → valgrind leak-free
 *
 *   test_server_session:
 *     - on_socket_recv() accepts the client connection
 *     - tunnel_config_ready callback fires
 *     - set_tun_active sends packet output through tun_output
 *     - client disconnect releases the session
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <limits.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <poll.h>
#include <time.h>

#include "fake_transport.h"
#include "libmqvpn.h"
#include "mqvpn_bind_posix.h"
#include "mqvpn_internal.h"
#include "mqvpn_server_internal.h"
#include "dgram_ctx.h"
#include <xquic/xquic.h>

/* Test infrastructure */

static int g_tests_run = 0;
static int g_tests_passed = 0;

#define TEST(name)                 \
    static void test_##name(void); \
    static void run_##name(void)   \
    {                              \
        g_tests_run++;             \
        printf("  %-50s ", #name); \
        test_##name();             \
        g_tests_passed++;          \
        printf("PASS\n");          \
    }                              \
    static void test_##name(void)

#define ASSERT_EQ(a, b)                                                                \
    do {                                                                               \
        if ((a) != (b)) {                                                              \
            printf("FAIL\n    %s:%d: %s == %lld, expected %lld\n", __FILE__, __LINE__, \
                   #a, (long long)(a), (long long)(b));                                \
            exit(1);                                                                   \
        }                                                                              \
    } while (0)

#define ASSERT_NE(a, b)                                                                \
    do {                                                                               \
        if ((a) == (b)) {                                                              \
            printf("FAIL\n    %s:%d: %s == %s (unexpected)\n", __FILE__, __LINE__, #a, \
                   #b);                                                                \
            exit(1);                                                                   \
        }                                                                              \
    } while (0)

#define ASSERT_NULL(a)                                                           \
    do {                                                                         \
        if ((a) != NULL) {                                                       \
            printf("FAIL\n    %s:%d: %s is not NULL\n", __FILE__, __LINE__, #a); \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

#define ASSERT_NOT_NULL(a)                                                   \
    do {                                                                     \
        if ((a) == NULL) {                                                   \
            printf("FAIL\n    %s:%d: %s is NULL\n", __FILE__, __LINE__, #a); \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

/* Mock callback state */

static int g_tun_output_called = 0;
static size_t g_tun_output_len;
static int g_tunnel_config_ready_called = 0;
static mqvpn_tunnel_info_t g_last_tunnel_info;
static int g_log_called = 0;
static int g_mtu_warning_called = 0;

static void
mock_tun_output(const uint8_t *pkt, size_t len, void *user_ctx)
{
    (void)pkt;
    (void)len;
    (void)user_ctx;
    g_tun_output_called++;
    g_tun_output_len = len;
}

static void
mock_tunnel_config_ready(const mqvpn_tunnel_info_t *info, void *user_ctx)
{
    (void)user_ctx;
    g_tunnel_config_ready_called++;
    if (info) memcpy(&g_last_tunnel_info, info, sizeof(g_last_tunnel_info));
}

static void
mock_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)user_ctx;
    if (level == MQVPN_LOG_WARN && strstr(msg, "exceeds available inner MTU"))
        g_mtu_warning_called++;
    g_log_called++;
}

static void
reset_mocks(void)
{
    g_tun_output_called = 0;
    g_tunnel_config_ready_called = 0;
    memset(&g_last_tunnel_info, 0, sizeof(g_last_tunnel_info));
    g_log_called = 0;
    g_mtu_warning_called = 0;
}

/* Helper: create a valid server config */

static mqvpn_config_t *
make_server_config(void)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    if (!cfg) return NULL;
    mqvpn_config_set_listen(cfg, "0.0.0.0", 443);
    mqvpn_config_set_subnet(cfg, "10.0.0.0/24");
    mqvpn_config_set_tls_cert(cfg, TEST_CERT_FILE, TEST_KEY_FILE);
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_ERROR);
    return cfg;
}

/* server_new tests */

TEST(server_new_null_config)
{
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    mqvpn_server_t *s = mqvpn_server_new(NULL, &cbs, NULL);
    ASSERT_NULL(s);
}

TEST(server_new_null_callbacks)
{
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_t *s = mqvpn_server_new(cfg, NULL, NULL);
    ASSERT_NULL(s);
    mqvpn_config_free(cfg);
}

TEST(server_new_bad_abi)
{
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.abi_version = 999;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NULL(s);
    mqvpn_config_free(cfg);
}

TEST(server_new_missing_tun_output)
{
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    /* tun_output = NULL */
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NULL(s);
    mqvpn_config_free(cfg);
}

TEST(server_new_missing_tunnel_config_ready)
{
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    /* tunnel_config_ready = NULL */
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NULL(s);
    mqvpn_config_free(cfg);
}

TEST(server_new_destroy)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = mock_log;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NOT_NULL(s);
    mqvpn_config_free(cfg);

    mqvpn_server_destroy(s);
}

TEST(server_destroy_null)
{
    /* Must not crash */
    mqvpn_server_destroy(NULL);
}

TEST(server_user_name_length)
{
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NOT_NULL(s);
    mqvpn_config_free(cfg);

    char name[65], names[2][64];
    memset(name, 'n', sizeof(name) - 1);
    name[63] = '\0';
    ASSERT_EQ(mqvpn_server_add_user(s, name, "original"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_add_user(s, name, "updated"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_list_users(s, names, 2), 1);
    ASSERT_EQ(strcmp(names[0], name), 0);

    name[63] = 'n';
    name[64] = '\0';
    ASSERT_EQ(mqvpn_server_add_user(s, name, "other"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_server_list_users(s, names, 2), 1);
    name[63] = '\0';
    ASSERT_EQ(strcmp(names[0], name), 0);

    mqvpn_server_destroy(s);
}

/* The server announces the BBR2 flag set it handed xquic, read back from the
 * built settings, so the line proves the config -> conn-settings input
 * wiring on this endpoint. Same text as the client's line. */
static int g_bbr2_lines = 0;
static char g_bbr2_line[160];

static void
bbr2_flags_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)user_ctx;
    const char *p = strstr(msg, "bbr2 flags: ");
    if (!p || level != MQVPN_LOG_INFO) return;
    g_bbr2_lines++;
    snprintf(g_bbr2_line, sizeof(g_bbr2_line), "%s", p);
}

static int
server_bbr2_flags_logged_for(int fast_convergence, int rttvar_compensation,
                             const char *want)
{
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);
    if (fast_convergence >= 0)
        mqvpn_config_set_bbr2_fast_convergence(cfg, fast_convergence);
    if (rttvar_compensation >= 0)
        mqvpn_config_set_bbr2_rttvar_compensation(cfg, rttvar_compensation);
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = bbr2_flags_log;

    g_bbr2_lines = 0;
    g_bbr2_line[0] = '\0';
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    if (!s) return 0;
    int ok = g_bbr2_lines == 1 && strcmp(g_bbr2_line, want) == 0;
    if (!ok)
        fprintf(stderr, "    bbr2 flags: lines=%d got='%s' want='%s'\n", g_bbr2_lines,
                g_bbr2_line, want);
    mqvpn_server_destroy(s);
    return ok;
}

TEST(server_logs_bbr2_flags)
{
    ASSERT_EQ(server_bbr2_flags_logged_for(
                  -1, -1, "bbr2 flags: fast_convergence=on rttvar_compensation=on"),
              1);
    ASSERT_EQ(server_bbr2_flags_logged_for(
                  0, -1, "bbr2 flags: fast_convergence=off rttvar_compensation=on"),
              1);
    ASSERT_EQ(server_bbr2_flags_logged_for(
                  -1, 0, "bbr2 flags: fast_convergence=on rttvar_compensation=off"),
              1);
    ASSERT_EQ(server_bbr2_flags_logged_for(
                  0, 0, "bbr2 flags: fast_convergence=off rttvar_compensation=off"),
              1);
}

TEST(server_egress_fd_budget)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = mock_log;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NOT_NULL(s);
    mqvpn_config_free(cfg);

    int budget = mqvpn_server_egress_fd_budget(s);
    ASSERT_EQ(budget > 0, 1);
    ASSERT_EQ(budget <= MQVPN_TCP_MAX_GLOBAL_FLOWS_DEFAULT, 1);

    /* NULL server → <= 0 (treat as tcp_egress disabled) */
    ASSERT_EQ(mqvpn_server_egress_fd_budget(NULL) <= 0, 1);

    mqvpn_server_destroy(s);
}

/* Lifecycle tests */

TEST(server_lifecycle)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = mock_log;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NOT_NULL(s);
    mqvpn_config_free(cfg);

    /* start() should trigger tunnel_config_ready */
    ASSERT_EQ(g_tunnel_config_ready_called, 0);
    ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);
    ASSERT_EQ(g_tunnel_config_ready_called, 1);

    /* Verify tunnel info: server gets .1 address in 10.0.0.0/24 */
    ASSERT_EQ(g_last_tunnel_info.assigned_ip[0], 10);
    ASSERT_EQ(g_last_tunnel_info.assigned_ip[1], 0);
    ASSERT_EQ(g_last_tunnel_info.assigned_ip[2], 0);
    ASSERT_EQ(g_last_tunnel_info.assigned_ip[3], 1);
    ASSERT_EQ(g_last_tunnel_info.mtu, 1382);

    /* tick() should succeed */
    ASSERT_EQ(mqvpn_server_tick(s), MQVPN_OK);

    /* get_interest() should return valid values */
    mqvpn_interest_t interest;
    ASSERT_EQ(mqvpn_server_get_interest(s, &interest), MQVPN_OK);
    ASSERT_NE(interest.next_timer_ms, 0);
    ASSERT_EQ(interest.tun_readable, 1);

    /* get_stats() should work */
    mqvpn_stats_t stats;
    ASSERT_EQ(mqvpn_server_get_stats(s, &stats), MQVPN_OK);
    ASSERT_EQ(stats.bytes_tx, 0);
    ASSERT_EQ(stats.bytes_rx, 0);

    /* stop and destroy */
    ASSERT_EQ(mqvpn_server_stop(s), MQVPN_OK);
    mqvpn_server_destroy(s);
}

TEST(server_lifecycle_with_tun_mtu)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_config_set_tun_mtu(cfg, 1350);

    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = mock_log;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NOT_NULL(s);
    mqvpn_config_free(cfg);

    ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);
    ASSERT_EQ(g_last_tunnel_info.mtu, 1350);

    mqvpn_server_stop(s);
    mqvpn_server_destroy(s);
}

TEST(server_lifecycle_with_path_mtu)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    ASSERT_EQ(mqvpn_config_set_path_mtu(cfg, 1500), MQVPN_OK);

    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = mock_log;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NOT_NULL(s);
    mqvpn_config_free(cfg);

    ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);
    ASSERT_EQ(g_last_tunnel_info.mtu, 1418);

    mqvpn_server_stop(s);
    mqvpn_server_destroy(s);
}

TEST(server_path_mtu_warning)
{
    const int mtus[] = {0, 1300, 1418, 1500};
    for (size_t i = 0; i < sizeof(mtus) / sizeof(mtus[0]); i++) {
        reset_mocks();
        mqvpn_config_t *cfg = make_server_config();
        ASSERT_EQ(mqvpn_config_set_path_mtu(cfg, 1500), MQVPN_OK);
        ASSERT_EQ(mqvpn_config_set_tun_mtu(cfg, mtus[i]), MQVPN_OK);
        ASSERT_EQ(mqvpn_config_set_log_level(cfg, MQVPN_LOG_WARN), MQVPN_OK);
        mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
        cbs.tun_output = mock_tun_output;
        cbs.tunnel_config_ready = mock_tunnel_config_ready;
        cbs.log = mock_log;
        mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
        ASSERT_NOT_NULL(s);
        mqvpn_config_free(cfg);
        ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);
        ASSERT_EQ(g_mtu_warning_called, mtus[i] > 1418);
        ASSERT_EQ(g_last_tunnel_info.mtu, mtus[i] ? mtus[i] : 1418);
        mqvpn_server_destroy(s);
    }
}

TEST(server_lifecycle_path_mtu_v6_minimum)
{
    static const struct {
        int path_mtu, v6, tun_mtu, reorder, result;
    } cases[] = {
        {1280, 0, 0, 0, MQVPN_OK},
        {1280, 1, 0, 0, MQVPN_ERR_INVALID_ARG},
        {1280, 1, 1500, 0, MQVPN_ERR_INVALID_ARG},
        {1377, 1, 0, 0, MQVPN_ERR_INVALID_ARG},
        {1378, 1, 0, 0, MQVPN_OK},
        {1378 + MQVPN_REORDER_HDR_LEN - 1, 1, 0, 1, MQVPN_ERR_INVALID_ARG},
        {1378 + MQVPN_REORDER_HDR_LEN, 1, 0, 1, MQVPN_OK},
        {0, 1, 0, 0, MQVPN_OK},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        reset_mocks();
        mqvpn_config_t *cfg = make_server_config();
        ASSERT_EQ(mqvpn_config_set_path_mtu(cfg, cases[i].path_mtu), MQVPN_OK);
        ASSERT_EQ(mqvpn_config_set_tun_mtu(cfg, cases[i].tun_mtu), MQVPN_OK);
        if (cases[i].v6) ASSERT_EQ(mqvpn_config_set_subnet6(cfg, "fd00::/112"), MQVPN_OK);
        if (cases[i].reorder)
            ASSERT_EQ(mqvpn_config_set_reorder_enabled(cfg, MQVPN_REORDER_ON), MQVPN_OK);
        mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
        cbs.tun_output = mock_tun_output;
        cbs.tunnel_config_ready = mock_tunnel_config_ready;
        cbs.log = mock_log;
        mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
        ASSERT_NOT_NULL(s);
        mqvpn_config_free(cfg);
        ASSERT_EQ(mqvpn_server_start(s), cases[i].result);
        ASSERT_EQ(g_tunnel_config_ready_called, cases[i].result == MQVPN_OK);
        if (cases[i].result != MQVPN_OK) {
            ASSERT_EQ(mqvpn_server_start(s), MQVPN_ERR_INVALID_ARG);
            ASSERT_EQ(g_tunnel_config_ready_called, 0);
        } else if (!cases[i].v6) {
            ASSERT_EQ(g_last_tunnel_info.mtu, 1182);
        }
        mqvpn_server_destroy(s);
    }
}

TEST(server_lifecycle_with_v6)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_config_set_subnet6(cfg, "fd00::/112");

    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = mock_log;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NOT_NULL(s);
    mqvpn_config_free(cfg);

    ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);
    ASSERT_EQ(g_tunnel_config_ready_called, 1);
    ASSERT_EQ(g_last_tunnel_info.has_v6, 1);

    mqvpn_server_destroy(s);
}

TEST(server_double_start)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);

    ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);
    /* Second start should fail */
    ASSERT_EQ(mqvpn_server_start(s), MQVPN_ERR_INVALID_ARG);

    mqvpn_server_destroy(s);
}

/* set_transport tests */

TEST(server_set_transport_args)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);

    struct sockaddr_in laddr = {.sin_family = AF_INET};
    static fake_transport_t t; /* ~130 KB: keep it off the ASan stack */
    fake_transport_init(&t);
    ASSERT_EQ(mqvpn_server_set_transport(s, fake_server_ops(), &t,
                                         (struct sockaddr *)&laddr, sizeof(laddr)),
              MQVPN_OK);
    /* Argument validation runs before the state check, so a bad argument is
     * INVALID_ARG even once a transport is installed. */
    ASSERT_EQ(mqvpn_server_set_transport(NULL, fake_server_ops(), &t, NULL, 0),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_server_set_transport(s, NULL, &t, NULL, 0), MQVPN_ERR_INVALID_ARG);
    /* An oversized local_addrlen is rejected, not clamped — but only when a
     * local_addr actually accompanies it (a length passed with a NULL
     * address is ignored, as it always was). */
    static fake_transport_t t2;
    fake_transport_init(&t2);
    const socklen_t too_long = (socklen_t)(sizeof(struct sockaddr_storage) + 1);
    /* A full-size object, not the 16-byte laddr above: were the length ever
     * clamped instead of rejected, the copy would then stay inside this object
     * and the test would still fail cleanly in a build without ASan. */
    struct sockaddr_storage big;
    memset(&big, 0, sizeof(big));
    big.ss_family = AF_INET;
    ASSERT_EQ(mqvpn_server_set_transport(s, fake_server_ops(), &t2,
                                         (struct sockaddr *)&big, too_long),
              MQVPN_ERR_INVALID_ARG);
    /* ...and the other half of that rule: the same length with a NULL address
     * is ignored, so this reaches the state check and is refused for being a
     * second install, not for its arguments. */
    ASSERT_EQ(mqvpn_server_set_transport(s, fake_server_ops(), &t2, NULL, too_long),
              MQVPN_ERR_INVALID_STATE);
    /* struct_size must cover `send`: a table declared shorter than that is
     * rejected before any field past the size is read. */
    mqvpn_server_transport_ops_t short_ops = *fake_server_ops();
    short_ops.struct_size = (uint32_t)offsetof(mqvpn_server_transport_ops_t, send);
    ASSERT_EQ(mqvpn_server_set_transport(s, &short_ops, &t2, NULL, 0),
              MQVPN_ERR_INVALID_ARG);

    mqvpn_server_destroy(s);
    /* Both refusals left the installed transport alone and never touched the
     * offered ctx: destroy finalises the first install and only that one. */
    ASSERT_EQ(t.release_calls, 1u);
    ASSERT_EQ(t2.release_calls, 0u);
}

/* Scope-per-connection behaviour -- a unique non-zero scope per accepted
 * connection, release_scope exactly once per close, scope 0 for pre-accept and
 * stateless-reset sends, and every scope released before the shared release --
 * needs a real handshake to observe, so it is NOT asserted in this file. A
 * recording transport in tests/test_server_double_connectip.c (which also
 * probes the scope-0 stateless-reset path) and the in-process exchange in
 * server_reconnect_manual_connect are what pin it. The fake transport here
 * covers the install-time contract only. */

TEST(server_get_stats_failure_reports_zero)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    static fake_transport_t t;
    fake_transport_init(&t);
    t.sends_accepted = 9;
    t.datagrams_accepted = 7;
    ASSERT_EQ(mqvpn_server_set_transport(s, fake_server_ops(), &t, NULL, 0), MQVPN_OK);
    mqvpn_stats_t st;
    ASSERT_EQ(mqvpn_server_get_stats(s, &st), MQVPN_OK);
    ASSERT_EQ(st.udp_tx_sends, 9u);
    ASSERT_EQ(st.udp_tx_datagrams, 7u);
    /* The fake scribbles 12345 into BOTH fields before failing, so each one
     * has to be asserted: a core that dropped one field and consumed the
     * other would otherwise pass. */
    t.stats_rc = MQVPN_ERR_ENGINE;
    ASSERT_EQ(mqvpn_server_get_stats(s, &st), MQVPN_OK);
    ASSERT_EQ(st.udp_tx_sends, 0u); /* failure contributes zero, never the scribble */
    ASSERT_EQ(st.udp_tx_datagrams, 0u);
    mqvpn_server_destroy(s);
}

TEST(server_start_without_transport_is_legal)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);
    static fake_transport_t t;
    fake_transport_init(&t);
    /* after start: refused */
    ASSERT_EQ(mqvpn_server_set_transport(s, fake_server_ops(), &t, NULL, 0),
              MQVPN_ERR_INVALID_STATE);
    /* And a send with no transport installed must degrade, not crash. An
     * unroutable short-header datagram of >= 23 bytes makes the engine answer
     * with a stateless reset, which is the server's only send that needs no
     * connection; svr_do_send's NULL check is the only thing between that and
     * a call through a NULL ops.send. */
    struct sockaddr_in from;
    memset(&from, 0, sizeof(from));
    from.sin_family = AF_INET;
    from.sin_port = htons(12345);
    from.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    uint8_t junk[64];
    for (size_t i = 0; i < sizeof(junk); i++)
        junk[i] = (uint8_t)(0x40 + i);
    junk[0] = 0x40; /* short header: not parsed as an Initial */
    mqvpn_server_on_socket_recv(s, junk, sizeof(junk), (struct sockaddr *)&from,
                                sizeof(from));
    mqvpn_server_tick(s);
    mqvpn_server_destroy(s);
    ASSERT_EQ(t.release_calls, 0u);
}

/* Query function null-safety tests */

TEST(server_get_stats_null)
{
    mqvpn_stats_t stats;
    ASSERT_EQ(mqvpn_server_get_stats(NULL, &stats), MQVPN_ERR_INVALID_ARG);
}

TEST(server_get_interest_null)
{
    mqvpn_interest_t interest;
    ASSERT_EQ(mqvpn_server_get_interest(NULL, &interest), MQVPN_ERR_INVALID_ARG);
}

TEST(server_tick_null)
{
    ASSERT_EQ(mqvpn_server_tick(NULL), MQVPN_ERR_INVALID_ARG);
}

TEST(server_on_tun_packet_null)
{
    uint8_t pkt[20] = {0x45};
    ASSERT_EQ(mqvpn_server_on_tun_packet(NULL, pkt, 20), MQVPN_ERR_INVALID_ARG);
}

TEST(server_on_socket_recv_null)
{
    uint8_t pkt[20];
    struct sockaddr_in addr = {.sin_family = AF_INET};
    ASSERT_EQ(mqvpn_server_on_socket_recv(NULL, pkt, 20, (struct sockaddr *)&addr,
                                          sizeof(addr)),
              MQVPN_ERR_INVALID_ARG);
}

/* reorder stats getter */

TEST(server_get_reorder_stats_null)
{
    mqvpn_reorder_stats_t rs;
    /* NULL server and NULL out both map to the -1 caller-bug sentinel. */
    ASSERT_EQ(mqvpn_server_get_reorder_stats(NULL, &rs), -1);

    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    ASSERT_NOT_NULL(s);
    ASSERT_EQ(mqvpn_server_get_reorder_stats(s, NULL), -1);
    mqvpn_server_destroy(s);
}

TEST(server_get_reorder_stats_no_conns)
{
    /* A live server with no connection (hence no reorder_rx engine) aggregates
     * to all-zero and returns 0 (success, not error). This pins the empty-sum
     * contract the control API and e2e rely on; the gap_count>0 evidence the
     * e2e asserts can only come from real in-tunnel out-of-order delivery,
     * which is exercised by tests/test_e2e_reorder.sh (needs sudo/netns) and
     * by the unit tests in tests/test_reorder_rx.c. The cross-conn fold itself
     * now delegates to mqvpn_reorder_stats_accumulate(), pinned to carry the
     * residence histogram by test_stats_accumulate_carries_residence(). */
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    ASSERT_NOT_NULL(s);
    ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);

    /* Pre-dirty the struct to confirm the getter zero-inits before summing. */
    mqvpn_reorder_stats_t rs;
    memset(&rs, 0xAB, sizeof(rs));
    ASSERT_EQ(mqvpn_server_get_reorder_stats(s, &rs), 0);
    ASSERT_EQ((long long)rs.gap_count, 0);
    ASSERT_EQ((long long)rs.gap_filled_count, 0);
    ASSERT_EQ((long long)rs.gap_timeout_count, 0);
    ASSERT_EQ((long long)rs.ack_demote_count, 0);
    ASSERT_EQ((long long)rs.delivered_count, 0);
    ASSERT_EQ((long long)rs.too_late_drop_count, 0);
    ASSERT_EQ((long long)rs.duplicate_drop_count, 0);
    ASSERT_EQ((long long)rs.pool_drop_count, 0);
    /* residence histogram + max are part of the snapshot too: confirm the getter
     * zero-inits the tail fields (0xAB pre-dirty above must not survive). */
    ASSERT_EQ((long long)rs.residence_bucket[0], 0);
    ASSERT_EQ((long long)rs.residence_bucket[MQVPN_REORDER_LAT_BUCKETS - 1], 0);
    ASSERT_EQ((long long)rs.residence_max_us, 0);

    mqvpn_server_destroy(s);
}

/* on_tun_packet with no sessions */

TEST(server_on_tun_packet_no_sessions)
{
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    mqvpn_server_start(s);

    /* With no sessions, on_tun_packet should return OK (early return, no ICMP) */
    uint8_t pkt[40];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x45; /* IPv4 */
    ASSERT_EQ(mqvpn_server_on_tun_packet(s, pkt, 40), MQVPN_OK);

    mqvpn_server_destroy(s);
}

/* test_server_session: session lifecycle callbacks */

static int g_client_connected_called = 0;
static uint32_t g_last_session_id = 0;
static int g_client_disconnected_called = 0;
static uint32_t g_last_disconnected_session_id = 0;

/* Ordered record of server-side session events: 'C' connected, 'D' disconnected
 * (id = session id = pool offset), 'X' = the server's "H3 connection closed" log
 * line (only when the server logs at INFO). Reset by loopback_setup. */
typedef struct {
    char kind;
    uint32_t id;
} ev_t;
#define EV_MAX 64
static ev_t g_ev[EV_MAX];
static int g_ev_n = 0;

static void
ev_add(char kind, uint32_t id)
{
    if (g_ev_n < EV_MAX) g_ev[g_ev_n++] = (ev_t){kind, id};
}

static int
ev_count(char kind)
{
    int n = 0;
    for (int i = 0; i < g_ev_n; i++)
        if (g_ev[i].kind == kind) n++;
    return n;
}

static void
mock_on_client_connected(const mqvpn_tunnel_info_t *info, uint32_t session_id,
                         void *user_ctx)
{
    (void)user_ctx;
    ev_add('C', session_id);
    g_client_connected_called++;
    g_last_session_id = session_id;
    if (info) {
        memcpy(&g_last_tunnel_info, info, sizeof(g_last_tunnel_info));
    }
}

static void
mock_on_client_disconnected(uint32_t session_id, mqvpn_error_t reason, void *user_ctx)
{
    (void)reason;
    (void)user_ctx;
    ev_add('D', session_id);
    g_client_disconnected_called++;
    g_last_disconnected_session_id = session_id;
}

/* Client mock callbacks for loopback test */

static int g_cli_tun_output_called = 0;
static size_t g_cli_tun_output_len;
static int g_cli_tunnel_ready_called = 0;
static mqvpn_tunnel_info_t g_cli_tunnel_info;

static void
mock_cli_tun_output(const uint8_t *pkt, size_t len, void *user_ctx)
{
    (void)pkt;
    (void)len;
    (void)user_ctx;
    g_cli_tun_output_called++;
    g_cli_tun_output_len = len;
}

static void
mock_cli_tunnel_ready(const mqvpn_tunnel_info_t *info, void *user_ctx)
{
    (void)user_ctx;
    g_cli_tunnel_ready_called++;
    if (info) memcpy(&g_cli_tunnel_info, info, sizeof(g_cli_tunnel_info));
}

static int g_cli_tunnel_closed_count = 0;
static mqvpn_error_t g_cli_tunnel_closed_reason = MQVPN_OK;

static void
mock_cli_tunnel_closed(mqvpn_error_t reason, void *user_ctx)
{
    (void)user_ctx;
    g_cli_tunnel_closed_count++;
    g_cli_tunnel_closed_reason = reason;
}

/* Counts the verifier site's own ERROR line; the CONNECT-IP e2e marker is
 * deliberately silent for TLS, so this line is what an operator sees. */
static int g_cli_tls_fail_log_count = 0;

static void
mock_cli_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)user_ctx;
    if (level == MQVPN_LOG_ERROR && msg &&
        strstr(msg, "TLS certificate verification failed"))
        g_cli_tls_fail_log_count++;
}

/* Packet relay helper: drain sockets and tick both engines */

static void
drain_and_tick(mqvpn_server_t *svr, void *svr_tctx, mqvpn_client_t *cli, void *cli_tctx,
               mqvpn_path_handle_t path_h)
{
    /* Drain server socket (packets from client), then the client's */
    mqvpn_bind_posix_server_drain(svr_tctx, svr, 64);
    mqvpn_bind_posix_path_drain(cli_tctx, cli, path_h, 64);

    mqvpn_server_tick(svr);
    mqvpn_client_tick(cli);
}

/* ── Single-path loopback fixture (shared by the TLS verifier cases) ── */

typedef struct {
    int svr_fd, cli_fd;
    /* POSIX bind contexts over the two fds. Borrowed: the library finalises
     * them inside destroy, the fds stay the fixture's to close. */
    void *svr_tctx;
    void *cli_tctx;
    struct sockaddr_in svr_addr, cli_addr;
    mqvpn_server_t *svr;
    mqvpn_client_t *cli;
    mqvpn_path_handle_t path_h;
} loopback_t;

/* Server certificate for the next loopback_setup. NULL = test.crt (self-
 * signed). Tests that need the two-tier chain point these at the chain-*
 * fixture and reset them after teardown. */
static const char *g_lb_server_cert = NULL;
static const char *g_lb_server_key = NULL;
/* Edits the server config of the next loopback_setup; tests reset it. */
static void (*g_lb_server_tweak)(mqvpn_config_t *cfg) = NULL;
/* Server [Reorder] mode for the next loopback_setup; tests reset it. */
static mqvpn_reorder_mode_t g_lb_server_reorder = MQVPN_REORDER_OFF;
/* Server PathMTU for the next loopback_setup; tests reset it. */
static int g_lb_server_path_mtu = 0;
static int g_lb_server_v6 = 0;

/* "sent ICMP..." debug lines the server logged (with tweak_svr_log_debug). */
static int g_svr_icmp_sent_logs = 0;

static void
lb_server_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)level;
    (void)user_ctx;
    if (msg && strcmp(msg, "H3 connection closed") == 0) ev_add('X', 0);
    if (msg && strncmp(msg, "sent ICMP", 9) == 0) g_svr_icmp_sent_logs++;
}

static void
tweak_svr_log_debug(mqvpn_config_t *cfg)
{
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_DEBUG);
}

/* Valid header checksum for a 20-byte IPv4 header. */
static void
ipv4_set_csum(uint8_t *p)
{
    uint32_t sum = 0;
    p[10] = p[11] = 0;
    for (int i = 0; i < 20; i += 2)
        sum += (uint32_t)p[i] << 8 | p[i + 1];
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    p[10] = (uint8_t)(~sum >> 8);
    p[11] = (uint8_t)~sum;
}

/* Sockets, server, client (with every client mock registered, tunnel_closed
 * and log included), one path, connect. `tweak` edits the client config
 * before mqvpn_client_new; NULL keeps the historical insecure=1 setup. Resets
 * the server and client mock counters. ASSERT_* exits the process, so there
 * is no partial-setup cleanup path. */
static void
loopback_setup(loopback_t *lb, void (*tweak)(mqvpn_config_t *cfg))
{
    reset_mocks();
    g_client_connected_called = 0;
    g_client_disconnected_called = 0;
    g_cli_tun_output_called = 0;
    g_cli_tunnel_ready_called = 0;
    g_cli_tunnel_closed_count = 0;
    g_cli_tunnel_closed_reason = MQVPN_OK;
    g_cli_tls_fail_log_count = 0;
    g_ev_n = 0;
    memset(&g_cli_tunnel_info, 0, sizeof(g_cli_tunnel_info));

    lb->svr_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    ASSERT_NE(lb->svr_fd, -1);
    lb->cli_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    ASSERT_NE(lb->cli_fd, -1);

    memset(&lb->svr_addr, 0, sizeof(lb->svr_addr));
    lb->svr_addr.sin_family = AF_INET;
    lb->svr_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    lb->svr_addr.sin_port = htons(0); /* OS picks port */
    /* Do NOT use assert() for calls with side effects — NDEBUG removes them */
    ASSERT_EQ(bind(lb->svr_fd, (struct sockaddr *)&lb->svr_addr, sizeof(lb->svr_addr)),
              0);

    memset(&lb->cli_addr, 0, sizeof(lb->cli_addr));
    lb->cli_addr.sin_family = AF_INET;
    lb->cli_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    lb->cli_addr.sin_port = htons(0);
    ASSERT_EQ(bind(lb->cli_fd, (struct sockaddr *)&lb->cli_addr, sizeof(lb->cli_addr)),
              0);

    socklen_t alen = sizeof(lb->svr_addr);
    getsockname(lb->svr_fd, (struct sockaddr *)&lb->svr_addr, &alen);
    alen = sizeof(lb->cli_addr);
    getsockname(lb->cli_fd, (struct sockaddr *)&lb->cli_addr, &alen);

    /* Server */
    mqvpn_config_t *svr_cfg = make_server_config();
    if (g_lb_server_v6)
        ASSERT_EQ(mqvpn_config_set_subnet6(svr_cfg, "fd00::/112"), MQVPN_OK);
    if (g_lb_server_cert)
        ASSERT_EQ(mqvpn_config_set_tls_cert(svr_cfg, g_lb_server_cert, g_lb_server_key),
                  MQVPN_OK);
    if (g_lb_server_reorder != MQVPN_REORDER_OFF)
        ASSERT_EQ(mqvpn_config_set_reorder_enabled(svr_cfg, g_lb_server_reorder),
                  MQVPN_OK);
    if (g_lb_server_tweak) g_lb_server_tweak(svr_cfg);
    if (g_lb_server_path_mtu)
        ASSERT_EQ(mqvpn_config_set_path_mtu(svr_cfg, g_lb_server_path_mtu), MQVPN_OK);
    mqvpn_server_callbacks_t svr_cbs = MQVPN_SERVER_CALLBACKS_INIT;
    svr_cbs.tun_output = mock_tun_output;
    svr_cbs.tunnel_config_ready = mock_tunnel_config_ready;
    svr_cbs.on_client_connected = mock_on_client_connected;
    svr_cbs.on_client_disconnected = mock_on_client_disconnected;
    svr_cbs.log = lb_server_log;
    lb->svr = mqvpn_server_new(svr_cfg, &svr_cbs, NULL);
    ASSERT_NOT_NULL(lb->svr);
    mqvpn_config_free(svr_cfg);
    lb->svr_tctx = NULL;
    mqvpn_bind_posix_opts_t svr_bopts = {0};
    svr_bopts.struct_size = sizeof(svr_bopts);
    svr_bopts.udp_gso = 1;
    svr_bopts.socket_buf_bytes = -1;
    snprintf(svr_bopts.tag, sizeof(svr_bopts.tag), "server");
    ASSERT_EQ(mqvpn_bind_posix_server_new(lb->svr_fd, &svr_bopts, &lb->svr_tctx),
              MQVPN_OK);
    ASSERT_EQ(mqvpn_server_set_transport(lb->svr, mqvpn_bind_posix_server_ops(),
                                         lb->svr_tctx, (struct sockaddr *)&lb->svr_addr,
                                         sizeof(lb->svr_addr)),
              MQVPN_OK);
    ASSERT_EQ(mqvpn_server_start(lb->svr), MQVPN_OK);

    /* Client */
    mqvpn_config_t *cli_cfg = mqvpn_config_new();
    mqvpn_config_set_server(cli_cfg, "127.0.0.1", ntohs(lb->svr_addr.sin_port));
    mqvpn_config_set_insecure(cli_cfg, 1);
    mqvpn_config_set_log_level(cli_cfg, MQVPN_LOG_ERROR);
    if (tweak) tweak(cli_cfg);

    mqvpn_client_callbacks_t cli_cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cli_cbs.tun_output = mock_cli_tun_output;
    cli_cbs.tunnel_config_ready = mock_cli_tunnel_ready;
    cli_cbs.tunnel_closed = mock_cli_tunnel_closed;
    cli_cbs.log = mock_cli_log;
    lb->cli = mqvpn_client_new(cli_cfg, &cli_cbs, NULL);
    ASSERT_NOT_NULL(lb->cli);
    mqvpn_config_free(cli_cfg);

    mqvpn_path_desc_t desc;
    memset(&desc, 0, sizeof(desc));
    desc.struct_size = sizeof(desc);
    memcpy(desc.local_addr, &lb->cli_addr, sizeof(lb->cli_addr));
    desc.local_addr_len = sizeof(lb->cli_addr);
    lb->cli_tctx = NULL;
    mqvpn_bind_posix_opts_t cli_bopts = {0};
    cli_bopts.struct_size = sizeof(cli_bopts);
    cli_bopts.udp_gso = 1;
    cli_bopts.socket_buf_bytes = -1;
    ASSERT_EQ(mqvpn_bind_posix_path_new(lb->cli_fd, &cli_bopts, &lb->cli_tctx), MQVPN_OK);
    lb->path_h = mqvpn_client_add_path(lb->cli, &desc, mqvpn_bind_posix_path_ops(),
                                       lb->cli_tctx, NULL);
    ASSERT_NE(lb->path_h, (mqvpn_path_handle_t)-1);

    mqvpn_client_set_server_addr(lb->cli, (struct sockaddr *)&lb->svr_addr,
                                 sizeof(lb->svr_addr));
    ASSERT_EQ(mqvpn_client_connect(lb->cli), MQVPN_OK);
}

/* Poll-driven pump of both engines until done(lb) or max_ms. QUIC PTO can be
 * 1 s+, hence the generous ceilings at the call sites. (The original phase-1
 * loop also bumped `elapsed` by one per iteration, so its 10000 was ~9.8 s;
 * max_ms is a budget of requested poll waits, charged whether or not poll()
 * blocked — an upper bound on wall-clock, never tighter than the original.) */
static void
loopback_pump_until(loopback_t *lb, int (*done)(loopback_t *lb), int max_ms)
{
    for (int elapsed = 0; elapsed < max_ms;) {
        drain_and_tick(lb->svr, lb->svr_tctx, lb->cli, lb->cli_tctx, lb->path_h);
        if (done(lb)) return;

        mqvpn_interest_t svr_int = {0}, cli_int = {0};
        mqvpn_server_get_interest(lb->svr, &svr_int);
        mqvpn_client_get_interest(lb->cli, &cli_int);
        int wait_ms = 50;
        if (svr_int.next_timer_ms > 0 && svr_int.next_timer_ms < wait_ms)
            wait_ms = svr_int.next_timer_ms;
        if (cli_int.next_timer_ms > 0 && cli_int.next_timer_ms < wait_ms)
            wait_ms = cli_int.next_timer_ms;
        if (wait_ms < 1) wait_ms = 1;

        struct pollfd pfds[2] = {
            {.fd = lb->svr_fd, .events = POLLIN},
            {.fd = lb->cli_fd, .events = POLLIN},
        };
        poll(pfds, 2, wait_ms);
        elapsed += wait_ms;
    }
}

static void
loopback_teardown(loopback_t *lb)
{
    /* Destroy first: it finalises both transport ctxs (so no drain may run
     * past this point), then the fds — which the fixture, not the library,
     * owns — are closed. */
    mqvpn_client_destroy(lb->cli);
    mqvpn_server_destroy(lb->svr);
    lb->cli_tctx = NULL;
    lb->svr_tctx = NULL;
    close(lb->svr_fd);
    close(lb->cli_fd);
}

static int
done_established(loopback_t *lb)
{
    (void)lb;
    return g_client_connected_called > 0 && g_cli_tunnel_ready_called > 0;
}

/* ── TLS: platform verifier (mqvpn_config_set_cert_verifier) ── */

#define VREC_MAX_CERTS 2

typedef struct {
    int calls;
    size_t n_certs;
    uint8_t der[VREC_MAX_CERTS][4096]; /* certs[0..1] as presented (leaf first) */
    size_t der_len[VREC_MAX_CERTS];
    char hostname[256];
    void *ctx;
    int ret; /* what the verifier returns: 0 accept, nonzero reject */
} verifier_rec_t;

static verifier_rec_t g_vrec;
static int g_verifier_ctx_token; /* identity only: the ctx must round-trip untouched */

static int
recording_verifier(const uint8_t *const certs[], const size_t cert_len[], size_t n_certs,
                   const char *hostname, void *ctx)
{
    g_vrec.calls++;
    g_vrec.n_certs = n_certs;
    for (size_t i = 0; i < VREC_MAX_CERTS; i++) {
        g_vrec.der_len[i] = 0;
        if (i < n_certs && cert_len[i] <= sizeof(g_vrec.der[i])) {
            memcpy(g_vrec.der[i], certs[i], cert_len[i]);
            g_vrec.der_len[i] = cert_len[i];
        }
    }
    snprintf(g_vrec.hostname, sizeof(g_vrec.hostname), "%s",
             hostname ? hostname : "(null)");
    g_vrec.ctx = ctx;
    return g_vrec.ret;
}

static size_t
read_whole_file(const char *path, uint8_t *buf, size_t cap)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;
    size_t n = fread(buf, 1, cap, fp);
    fclose(fp);
    if (n == cap) return 0; /* truncated read must not look like success */
    return n;
}

static void
tweak_accepting_verifier_with_sni(mqvpn_config_t *cfg)
{
    mqvpn_config_set_insecure(cfg, 0);
    mqvpn_config_set_tls_server_name(cfg, "mqvpn-test");
    mqvpn_config_set_cert_verifier(cfg, recording_verifier, &g_verifier_ctx_token);
}

static void
tweak_rejecting_verifier(mqvpn_config_t *cfg)
{
    mqvpn_config_set_insecure(cfg, 0);
    mqvpn_config_set_reconnect(cfg, 0, 0); /* settle in CLOSED instead of RECONNECTING */
    mqvpn_config_set_cert_verifier(cfg, recording_verifier, NULL);
}

static void
tweak_accepting_verifier_host_mismatch(mqvpn_config_t *cfg)
{
    /* no ServerName: hostname is the server host "127.0.0.1", which the
     * certificate's CN (mqvpn-test) does not match — only the verifier can
     * say yes */
    mqvpn_config_set_insecure(cfg, 0);
    mqvpn_config_set_cert_verifier(cfg, recording_verifier, NULL);
}

static int
done_client_closed(loopback_t *lb)
{
    return mqvpn_client_get_state(lb->cli) == MQVPN_STATE_CLOSED;
}

TEST(client_verifier_accepts_presented_chain)
{
    uint8_t der[4096];
    size_t der_len = read_whole_file(TEST_CERT_DER_FILE, der, sizeof(der));
    ASSERT_NE(der_len, 0);
    memset(&g_vrec, 0, sizeof(g_vrec));
    g_vrec.ret = 0;

    loopback_t lb;
    loopback_setup(&lb, tweak_accepting_verifier_with_sni);
    loopback_pump_until(&lb, done_established, 10000);

    /* The verifier is the sole judge: a self-signed cert the library would
     * reject gets through because the platform said yes. */
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(g_vrec.calls, 1);
    ASSERT_EQ(g_vrec.n_certs, 1);
    ASSERT_EQ(g_vrec.der_len[0], der_len);
    ASSERT_EQ(memcmp(g_vrec.der[0], der, der_len), 0);
    ASSERT_EQ(strcmp(g_vrec.hostname, "mqvpn-test"), 0); /* ServerName wins over host */
    ASSERT_EQ(g_vrec.ctx == &g_verifier_ctx_token, 1);
    ASSERT_EQ(g_cli_tunnel_closed_count, 0);
    ASSERT_EQ(g_cli_tls_fail_log_count, 0);
    loopback_teardown(&lb);
}

TEST(client_verifier_is_the_hostname_judge)
{
    memset(&g_vrec, 0, sizeof(g_vrec));
    g_vrec.ret = 0;

    loopback_t lb;
    loopback_setup(&lb, tweak_accepting_verifier_host_mismatch);
    loopback_pump_until(&lb, done_established, 10000);

    /* The library performs no hostname check under APP_VERIFY: the name the
     * verifier judged is the mismatching host, and the tunnel still came up. */
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(g_vrec.calls, 1);
    ASSERT_EQ(strcmp(g_vrec.hostname, "127.0.0.1"), 0);
    ASSERT_EQ(g_cli_tunnel_closed_count, 0);
    ASSERT_EQ(g_cli_tls_fail_log_count, 0);
    loopback_teardown(&lb);
}

TEST(client_verifier_reject_signals_tls_once)
{
    memset(&g_vrec, 0, sizeof(g_vrec));
    g_vrec.ret = -1;

    loopback_t lb;
    loopback_setup(&lb, tweak_rejecting_verifier);
    /* The rejection fails the handshake; xquic sends the alert, drains, and
     * closes. With reconnect off the client ends in CLOSED. */
    loopback_pump_until(&lb, done_client_closed, 10000);

    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_CLOSED);
    ASSERT_EQ(g_vrec.calls, 1);
    ASSERT_EQ(strcmp(g_vrec.hostname, "127.0.0.1"), 0); /* no ServerName: server host */
    ASSERT_EQ(g_cli_tunnel_ready_called, 0);
    /* tunnel_closed(TLS) fired from the verifier site, and the later
     * connection-close notify was suppressed by the once-gate. The e2e marker
     * is silent for TLS, so the verifier site's own ERROR line must be there. */
    ASSERT_EQ(g_cli_tunnel_closed_count, 1);
    ASSERT_EQ(g_cli_tunnel_closed_reason, MQVPN_ERR_TLS);
    ASSERT_EQ(g_cli_tls_fail_log_count, 1);
    loopback_teardown(&lb);
}

static void
tweak_secure_no_verifier(mqvpn_config_t *cfg)
{
    mqvpn_config_set_insecure(cfg, 0);
    mqvpn_config_set_reconnect(cfg, 0, 0);
}

static void
tweak_secure_no_verifier_sni(mqvpn_config_t *cfg)
{
    tweak_secure_no_verifier(cfg);
    mqvpn_config_set_tls_server_name(cfg, "mqvpn-test"); /* == SAN of test.crt */
}

/* Run body with the client's root store pinned to path. SSL_CERT_FILE is read
 * once, when the client engine's SSL_CTX is created (mqvpn_client_new →
 * SSL_CTX_set_default_verify_paths). The fixture's server engine reads it
 * too; harmless — it never verifies client certs. ASSERT_* exits the
 * process, so the restore only matters on the success path. */
static void
with_ssl_cert_file(const char *path, void (*body)(void))
{
    const char *prev = getenv("SSL_CERT_FILE");
    char saved[PATH_MAX];
    int had = 0;
    if (prev) {
        snprintf(saved, sizeof(saved), "%s", prev);
        had = 1;
    }
    ASSERT_EQ(setenv("SSL_CERT_FILE", path, 1), 0);
    body();
    if (had)
        setenv("SSL_CERT_FILE", saved, 1);
    else
        unsetenv("SSL_CERT_FILE");
}

/* No verifier: the library rejects the server certificate inside the
 * handshake, and the platform hears it once, as TLS — one ERROR line,
 * tunnel_closed(MQVPN_ERR_TLS), and the conn-close notify after the drain
 * suppressed by the once-gate. Every X509 error ends the same way. */
static void
expect_library_tls_rejection(void (*tweak)(mqvpn_config_t *cfg))
{
    loopback_t lb;
    loopback_setup(&lb, tweak);
    loopback_pump_until(&lb, done_client_closed, 10000);

    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_CLOSED);
    ASSERT_EQ(g_cli_tunnel_ready_called, 0);
    ASSERT_EQ(g_cli_tunnel_closed_count, 1);
    ASSERT_EQ(g_cli_tunnel_closed_reason, MQVPN_ERR_TLS);
    ASSERT_EQ(g_cli_tls_fail_log_count, 1);
    loopback_teardown(&lb);
}

TEST(client_secure_without_verifier_rejects_self_signed_as_tls)
{
    /* X509 error 18, rejected inside the library before any callback */
    expect_library_tls_rejection(tweak_secure_no_verifier);
}

static void
hostname_mismatch_body(void)
{
    /* test.crt is trusted, but with no ServerName the name checked is the
     * server host 127.0.0.1, which mqvpn-test does not match */
    expect_library_tls_rejection(tweak_secure_no_verifier);
}

TEST(client_secure_without_verifier_rejects_hostname_mismatch_as_tls)
{
    with_ssl_cert_file(TEST_CERT_FILE, hostname_mismatch_body);
}

static void
expired_body(void)
{
    /* expired.crt is its own trust anchor and matches the ServerName: the
     * only error left is X509 error 10 (expired) */
    g_lb_server_cert = TEST_EXPIRED_CERT_FILE;
    g_lb_server_key = TEST_EXPIRED_KEY_FILE;
    expect_library_tls_rejection(tweak_secure_no_verifier_sni);
    g_lb_server_cert = NULL;
    g_lb_server_key = NULL;
}

TEST(client_secure_without_verifier_rejects_expired_as_tls)
{
    with_ssl_cert_file(TEST_EXPIRED_CERT_FILE, expired_body);
}

static void
tweak_secure_no_verifier_reconnect(mqvpn_config_t *cfg)
{
    tweak_secure_no_verifier(cfg);
    mqvpn_config_set_reconnect(cfg, 1, 1);
}

static void
tweak_rejecting_verifier_reconnect(mqvpn_config_t *cfg)
{
    tweak_rejecting_verifier(cfg);
    mqvpn_config_set_reconnect(cfg, 1, 1);
}

/* Reconnect on: a rejected certificate still ends in CLOSED, not
 * RECONNECTING — the same server would present the same certificate. Both
 * rejection sites: the library's own check and the platform verifier. */
TEST(client_tls_rejection_does_not_reconnect)
{
    expect_library_tls_rejection(tweak_secure_no_verifier_reconnect);

    memset(&g_vrec, 0, sizeof(g_vrec));
    g_vrec.ret = -1;
    expect_library_tls_rejection(tweak_rejecting_verifier_reconnect);
    ASSERT_EQ(g_vrec.calls, 1);
}

TEST(client_unreachable_server_reports_closed)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_secure_no_verifier);

    /* Pump the client alone: the server never reads its socket, so no
     * certificate is ever judged, and the handshake-stall close is a plain
     * MQVPN_ERR_CLOSED, not TLS. */
    for (int elapsed = 0; elapsed < 15000 && !done_client_closed(&lb); elapsed += 50) {
        mqvpn_bind_posix_path_drain(lb.cli_tctx, lb.cli, lb.path_h, 64);
        mqvpn_client_tick(lb.cli);
        poll(NULL, 0, 50);
    }

    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_CLOSED);
    ASSERT_EQ(g_cli_tunnel_closed_count, 1);
    ASSERT_EQ(g_cli_tunnel_closed_reason, MQVPN_ERR_CLOSED);
    ASSERT_EQ(g_cli_tls_fail_log_count, 0);
    loopback_teardown(&lb);
}

/* ── Two-tier chain: leaf ← intermediate ← committed, untrusted chain-root.der ── */

static void
use_chain_server_cert(void)
{
    g_lb_server_cert = TEST_CHAIN_CERT_FILE;
    g_lb_server_key = TEST_CHAIN_KEY_FILE;
}

static void
use_default_server_cert(void)
{
    g_lb_server_cert = NULL;
    g_lb_server_key = NULL;
}

TEST(client_verifier_receives_chain_leaf_first)
{
    uint8_t leaf[4096], inter[4096];
    size_t leaf_len = read_whole_file(TEST_CHAIN_LEAF_DER_FILE, leaf, sizeof(leaf));
    size_t inter_len =
        read_whole_file(TEST_CHAIN_INTERMEDIATE_DER_FILE, inter, sizeof(inter));
    ASSERT_NE(leaf_len, 0);
    ASSERT_NE(inter_len, 0);
    memset(&g_vrec, 0, sizeof(g_vrec));
    g_vrec.ret = 0;

    /* The server serves fullchain (leaf + intermediate). The API contract is
     * certs[0] = leaf, certs[1..] = intermediates as presented, nothing added
     * (the root is in no store and is not part of the file). */
    use_chain_server_cert();
    loopback_t lb;
    loopback_setup(&lb, tweak_accepting_verifier_with_sni);
    loopback_pump_until(&lb, done_established, 10000);

    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(g_vrec.calls, 1);
    ASSERT_EQ(g_vrec.n_certs, 2);
    ASSERT_EQ(g_vrec.der_len[0], leaf_len);
    ASSERT_EQ(memcmp(g_vrec.der[0], leaf, leaf_len), 0);
    ASSERT_EQ(g_vrec.der_len[1], inter_len);
    ASSERT_EQ(memcmp(g_vrec.der[1], inter, inter_len), 0);
    ASSERT_EQ(g_cli_tunnel_closed_count, 0);
    loopback_teardown(&lb);
    use_default_server_cert();
}

static void
unknown_issuer_body(void)
{
    /* A chain whose root is in no store: unknown issuer (X509 error 20),
     * which xquic's legacy path routes through cb_cert_verify before
     * rejecting. It must be reported once, like any other X509 error. */
    use_chain_server_cert();
    expect_library_tls_rejection(tweak_secure_no_verifier);
    use_default_server_cert();
}

TEST(client_secure_without_verifier_rejects_unknown_issuer_as_tls)
{
    /* Pin the client's store to test.crt so the chain's root is provably
     * absent whatever the host's /etc/ssl holds. */
    with_ssl_cert_file(TEST_CERT_FILE, unknown_issuer_body);
}

static void
tweak_insecure_with_rejecting_verifier(mqvpn_config_t *cfg)
{
    /* insecure stays 1 (fixture default); the verifier would reject */
    mqvpn_config_set_cert_verifier(cfg, recording_verifier, NULL);
}

static void
tweak_secure_sni_only(mqvpn_config_t *cfg)
{
    mqvpn_config_set_insecure(cfg, 0);
    mqvpn_config_set_tls_server_name(cfg, "mqvpn-test"); /* == SAN of test.crt */
}

static void
default_root_paths_body(void)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_secure_sni_only);
    loopback_pump_until(&lb, done_established, 10000);

    /* No verifier, insecure=0: the library verifies against its default root
     * paths. With test.crt as the store, the self-signed cert is its own
     * trust anchor and the CN matches the ServerName. */
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(g_cli_tunnel_closed_count, 0);
    loopback_teardown(&lb);
}

TEST(client_secure_without_verifier_uses_default_root_paths)
{
    with_ssl_cert_file(TEST_CERT_FILE, default_root_paths_body);
}

/* Note: all pump loops below use poll() instead of usleep() for CI robustness.
 * This avoids timing issues on slow CI runners where QUIC PTO (1s+) can expire. */

/* test_server_session tests */

TEST(server_session_callbacks_registered)
{
    /* Verify that on_client_connected/disconnected callbacks are accepted */
    reset_mocks();
    g_client_connected_called = 0;
    g_client_disconnected_called = 0;

    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    cbs.log = mock_log;
    cbs.on_client_connected = mock_on_client_connected;
    cbs.on_client_disconnected = mock_on_client_disconnected;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    ASSERT_NOT_NULL(s);
    mqvpn_config_free(cfg);

    ASSERT_EQ(mqvpn_server_start(s), MQVPN_OK);

    /* No clients connected yet */
    ASSERT_EQ(g_client_connected_called, 0);
    ASSERT_EQ(g_client_disconnected_called, 0);

    /* Stats should show zero */
    mqvpn_stats_t stats;
    ASSERT_EQ(mqvpn_server_get_stats(s, &stats), MQVPN_OK);
    ASSERT_EQ(stats.bytes_tx, 0);
    ASSERT_EQ(stats.bytes_rx, 0);

    mqvpn_server_destroy(s);
}

TEST(server_set_transport_once)
{
    /* Verify set_transport is accepted exactly once */
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);

    struct sockaddr_in laddr;
    memset(&laddr, 0, sizeof(laddr));
    laddr.sin_family = AF_INET;
    laddr.sin_port = htons(443);
    laddr.sin_addr.s_addr = htonl(INADDR_ANY);

    static fake_transport_t t1, t2; /* ~130 KB each: keep off the ASan stack */
    fake_transport_init(&t1);
    fake_transport_init(&t2);
    ASSERT_EQ(mqvpn_server_set_transport(s, fake_server_ops(), &t1,
                                         (struct sockaddr *)&laddr, sizeof(laddr)),
              MQVPN_OK);
    /* Once only: the second install is refused and the offered ctx untouched. */
    ASSERT_EQ(mqvpn_server_set_transport(s, fake_server_ops(), &t2, NULL, 0),
              MQVPN_ERR_INVALID_STATE);
    /* Bad tables are rejected before anything is stored. */
    mqvpn_server_transport_ops_t bad = *fake_server_ops();
    bad.send = NULL;
    ASSERT_EQ(mqvpn_server_set_transport(s, &bad, &t2, NULL, 0), MQVPN_ERR_INVALID_ARG);

    mqvpn_server_destroy(s);
    ASSERT_EQ(t1.release_calls, 1u); /* installed ctx finalised by destroy */
    ASSERT_EQ(t2.release_calls, 0u); /* refused ctx stays caller-owned */
}

TEST(server_session_on_tun_v6_no_sessions)
{
    /* IPv6 packet with no sessions: early return, no ICMP */
    reset_mocks();
    mqvpn_config_t *cfg = make_server_config();
    mqvpn_config_set_subnet6(cfg, "fd00::/112");

    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;

    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    mqvpn_server_start(s);

    int baseline = g_tun_output_called;

    /* IPv6 packet to unknown dest within pool */
    uint8_t pkt6[60];
    memset(pkt6, 0, sizeof(pkt6));
    pkt6[0] = 0x60; /* IPv6 */
    pkt6[4] = 0;
    pkt6[5] = 20; /* payload length */
    pkt6[6] = 59; /* next header: no next */
    pkt6[7] = 64; /* hop limit */
    /* src: fd00::100 */
    pkt6[8] = 0xfd;
    pkt6[23] = 0x01;
    /* dst: fd00::50 (no session) */
    pkt6[24] = 0xfd;
    pkt6[39] = 0x32;

    /* n_sessions == 0: early return, no ICMP generated */
    ASSERT_EQ(mqvpn_server_on_tun_packet(s, pkt6, 60), MQVPN_OK);
    ASSERT_EQ(g_tun_output_called, baseline);

    mqvpn_server_destroy(s);
}

/* test_server_session: QUIC loopback integration test
 *
 * Per impl_plan M1-5:
 *   - on_socket_recv() accepts the client connection
 *   - tunnel_config_ready callback fires
 *   - set_tun_active sends packet output through tun_output
 *   - client disconnect releases the session
 */
/* ── Reorder shim: the MTU makes room for its header only when negotiated ── */

static void
tweak_reorder_on(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_reorder_enabled(cfg, MQVPN_REORDER_ON), MQVPN_OK);
}

/* One loopback tunnel with the given [Reorder] modes. *cli_mtu is the
 * client's tunnel MTU (tunnel_config_ready), *svr_mtu the one the server
 * reports for that client (on_client_connected, the last writer of
 * g_last_tunnel_info once the tunnel is up). */
static void
reorder_mtu_run(mqvpn_reorder_mode_t cli_mode, mqvpn_reorder_mode_t svr_mode,
                int *cli_mtu, int *svr_mtu)
{
    loopback_t lb;
    g_lb_server_reorder = svr_mode;
    loopback_setup(&lb, cli_mode == MQVPN_REORDER_ON ? tweak_reorder_on : NULL);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_client_connected_called, 1);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    *cli_mtu = g_cli_tunnel_info.mtu;
    *svr_mtu = g_last_tunnel_info.mtu;
    loopback_teardown(&lb);
    g_lb_server_reorder = MQVPN_REORDER_OFF;
}

static void
tweak_path_mtu_1500(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_path_mtu(cfg, 1500), MQVPN_OK);
}

/* PathMTU on both ends raises the negotiated tunnel MTU from 1382 to 1418. */
TEST(server_path_mtu_negotiated)
{
    loopback_t lb;
    g_lb_server_path_mtu = 1500;
    loopback_setup(&lb, tweak_path_mtu_1500);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(g_cli_tunnel_info.mtu, 1418);
    ASSERT_EQ(g_last_tunnel_info.mtu, 1418);
    loopback_teardown(&lb);
    g_lb_server_path_mtu = 0;
}

static int g_small_client_path_mtu;
static void
tweak_small_path_mtu(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_reconnect(cfg, 0, 0), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_path_mtu(cfg, g_small_client_path_mtu), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_reorder_enabled(cfg, g_lb_server_reorder), MQVPN_OK);
    if (g_lb_server_reorder != MQVPN_REORDER_OFF)
        ASSERT_EQ(mqvpn_config_set_tun_mtu(cfg, 1280), MQVPN_OK);
}

static int
done_v6_packet(loopback_t *lb)
{
    (void)lb;
    return g_cli_tun_output_called > 0 && g_tun_output_called > 0;
}

TEST(client_path_mtu_v6_minimum)
{
    static const struct {
        int path_mtu, reorder, v6, ok;
    } cases[] = {
        {1280, 0, 0, 1},
        {1280, 0, 1, 0},
        {1377, 0, 1, 0},
        {1378, 0, 1, 1},
        {1378 + MQVPN_REORDER_HDR_LEN - 1, 1, 1, 0},
        {1378 + MQVPN_REORDER_HDR_LEN, 1, 1, 1},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        loopback_t lb;
        g_small_client_path_mtu = cases[i].path_mtu;
        g_lb_server_v6 = cases[i].v6;
        g_lb_server_reorder = cases[i].reorder ? MQVPN_REORDER_ON : MQVPN_REORDER_OFF;
        /* Use a valid server MTU to isolate client-side rejection. */
        g_lb_server_path_mtu = cases[i].ok ? cases[i].path_mtu : 0;
        loopback_setup(&lb, tweak_small_path_mtu);
        loopback_pump_until(&lb, cases[i].ok ? done_established : done_client_closed,
                            10000);
        ASSERT_EQ(g_cli_tunnel_ready_called, cases[i].ok);
        if (!cases[i].ok) {
            ASSERT_EQ(g_cli_tunnel_closed_count, 1);
            ASSERT_EQ(g_cli_tunnel_closed_reason, MQVPN_ERR_INVALID_ARG);
        } else if (cases[i].v6) {
            ASSERT_EQ(g_cli_tunnel_info.mtu, 1280);
            ASSERT_EQ(mqvpn_client_set_tun_active(lb.cli, 1, -1), MQVPN_OK);
            uint8_t pkt[1280] = {0x60};
            pkt[4] = 4;
            pkt[5] = 216; /* 1240-byte IPv6 payload */
            pkt[6] = 59;  /* No Next Header */
            pkt[7] = 64;
            memcpy(pkt + 8, g_cli_tunnel_info.assigned_ip6, 16);
            ASSERT_EQ(inet_pton(AF_INET6, "2001:db8::1", pkt + 24), 1);
            ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, pkt, sizeof(pkt)), MQVPN_OK);
            memcpy(pkt + 8, pkt + 24, 16);
            memcpy(pkt + 24, g_cli_tunnel_info.assigned_ip6, 16);
            ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, pkt, sizeof(pkt)), MQVPN_OK);
            loopback_pump_until(&lb, done_v6_packet, 10000);
            ASSERT_EQ(g_tun_output_called, 1);
            ASSERT_EQ(g_cli_tun_output_called, 1);
            ASSERT_EQ(g_tun_output_len, sizeof(pkt));
            ASSERT_EQ(g_cli_tun_output_len, sizeof(pkt));
        } else {
            ASSERT_EQ(g_cli_tunnel_info.mtu, 1182);
        }
        loopback_teardown(&lb);
    }
    g_lb_server_v6 = 0;
    g_lb_server_path_mtu = 0;
    g_lb_server_reorder = MQVPN_REORDER_OFF;
}

/* ---- Reorder gap deadline reaches get_interest ---- */

static void
tweak_reorder_wait_30(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_reorder_enabled(cfg, MQVPN_REORDER_ON), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_reorder_wait(cfg, 30), MQVPN_OK);
}

static double
gap_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec / 1e6;
}

/* Run both ends the way a platform loop does: each side ticks only when its
 * own socket is readable or its own next_timer_ms has expired. (The shared
 * loopback_pump_until ticks at least every 50 ms, which would hide a deadline
 * that get_interest does not report.) Stops early once *watch reaches target. */
static void
gap_run_honest_loop(loopback_t *lb, double dur_ms, const int *watch, int target)
{
    double start = gap_now_ms(), due_s = start, due_c = start;
    for (;;) {
        double now = gap_now_ms();
        if (now - start >= dur_ms || (watch && *watch >= target)) return;
        double next = due_s < due_c ? due_s : due_c;
        double left = dur_ms - (now - start);
        int to = next > now ? (int)(next - now) + 1 : 0;
        if (to > left) to = (int)left + 1;
        struct pollfd pf[2] = {
            {.fd = lb->svr_fd, .events = POLLIN},
            {.fd = lb->cli_fd, .events = POLLIN},
        };
        poll(pf, 2, to);
        now = gap_now_ms();
        mqvpn_interest_t in = {0};
        if ((pf[0].revents & POLLIN) || now >= due_s) {
            mqvpn_bind_posix_server_drain(lb->svr_tctx, lb->svr, 64);
            mqvpn_server_tick(lb->svr);
            mqvpn_server_get_interest(lb->svr, &in);
            due_s = gap_now_ms() + in.next_timer_ms;
        }
        if ((pf[1].revents & POLLIN) || now >= due_c) {
            mqvpn_bind_posix_path_drain(lb->cli_tctx, lb->cli, lb->path_h, 64);
            mqvpn_client_tick(lb->cli);
            mqvpn_client_get_interest(lb->cli, &in);
            due_c = gap_now_ms() + in.next_timer_ms;
        }
    }
}

static void
gap_discard_pending(int fd)
{
    uint8_t b[4096];
    while (recv(fd, b, sizeof(b), MSG_DONTWAIT) > 0) {}
}

/* to_server != 0: client -> server (the server's receiver reorders). One
 * tunnel datagram is lost, one more arrives, then the flow goes silent: the
 * buffered datagram must come out at the gap timeout, not at the next
 * unrelated wake. */
static void
gap_deadline_run(int to_server)
{
    loopback_t lb;
    g_lb_server_tweak = tweak_reorder_wait_30;
    loopback_setup(&lb, tweak_reorder_wait_30);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(mqvpn_client_set_tun_active(lb.cli, 1, -1), MQVPN_OK);

    /* An inner IPv4/UDP packet, 5000 -> 443, between the client's tunnel
     * address and an outside host. */
    uint8_t pkt[200] = {0};
    const uint8_t far[4] = {8, 8, 8, 8};
    const uint8_t *cip = (const uint8_t *)g_cli_tunnel_info.assigned_ip;
    pkt[0] = 0x45;
    pkt[3] = (uint8_t)sizeof(pkt);
    pkt[8] = 64;
    pkt[9] = 17;
    memcpy(pkt + 12, to_server ? cip : far, 4);
    memcpy(pkt + 16, to_server ? far : cip, 4);
    pkt[20] = 0x13;
    pkt[21] = 0x88;
    pkt[22] = 0x01;
    pkt[23] = 0xbb;
    pkt[25] = (uint8_t)(sizeof(pkt) - 20);

    const int *delivered = to_server ? &g_tun_output_called : &g_cli_tun_output_called;
    int rx_fd = to_server ? lb.svr_fd : lb.cli_fd;
#define GAP_SEND()                                                                     \
    do {                                                                               \
        if (to_server) {                                                               \
            ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, pkt, sizeof(pkt)), MQVPN_OK); \
            mqvpn_client_tick(lb.cli);                                                 \
        } else {                                                                       \
            ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, pkt, sizeof(pkt)), MQVPN_OK); \
            mqvpn_server_tick(lb.svr);                                                 \
        }                                                                              \
    } while (0)

    /* Establish the reorder flow, then let both ends go quiet. */
    int base = *delivered;
    for (int i = 0; i < 10; i++) {
        GAP_SEND();
        gap_run_honest_loop(&lb, 5, NULL, 0);
    }
    gap_run_honest_loop(&lb, 300, NULL, 0);
    ASSERT_EQ(*delivered - base, 10);

    base = *delivered;
    gap_discard_pending(rx_fd);
    GAP_SEND();
    gap_discard_pending(rx_fd); /* this datagram is lost on the wire */
    GAP_SEND();
#undef GAP_SEND

    /* 30 ms wait; without the deadline in get_interest neither side wakes for
     * seconds. 2 s leaves room for slow sanitizer runners. */
    gap_run_honest_loop(&lb, 2000, delivered, base + 1);
    ASSERT_EQ(*delivered - base, 1);

    mqvpn_reorder_stats_t rs;
    memset(&rs, 0, sizeof(rs));
    if (to_server)
        ASSERT_EQ(mqvpn_server_get_reorder_stats(lb.svr, &rs), MQVPN_OK);
    else
        ASSERT_EQ(mqvpn_client_get_reorder_stats(lb.cli, &rs), MQVPN_OK);
    ASSERT_EQ(rs.gap_timeout_count, 1);

    loopback_teardown(&lb);
    g_lb_server_tweak = NULL;
}

TEST(server_get_interest_wakes_for_reorder_gap_deadline)
{
    gap_deadline_run(1);
}

TEST(client_get_interest_wakes_for_reorder_gap_deadline)
{
    gap_deadline_run(0);
}

TEST(server_reorder_mtu_only_when_negotiated)
{
    int cli_off, svr_off, cli, svr;

    reorder_mtu_run(MQVPN_REORDER_OFF, MQVPN_REORDER_OFF, &cli_off, &svr_off);
    ASSERT_NE(cli_off, 0);
    ASSERT_NE(svr_off, 0);

    /* Client on, server off: no echo, so nothing is ever stamped. */
    reorder_mtu_run(MQVPN_REORDER_ON, MQVPN_REORDER_OFF, &cli, &svr);
    ASSERT_EQ(cli, cli_off);
    ASSERT_EQ(svr, svr_off);

    /* Server on, client off: the client did not offer it, no echo either. */
    reorder_mtu_run(MQVPN_REORDER_OFF, MQVPN_REORDER_ON, &cli, &svr);
    ASSERT_EQ(cli, cli_off);
    ASSERT_EQ(svr, svr_off);

    /* Both on: negotiated, so every stamped packet carries the
     * reorder header (MQVPN_REORDER_HDR_LEN) and both ends make room for it. */
    reorder_mtu_run(MQVPN_REORDER_ON, MQVPN_REORDER_ON, &cli, &svr);
    ASSERT_EQ(cli, cli_off - MQVPN_REORDER_HDR_LEN);
    ASSERT_EQ(svr, svr_off - MQVPN_REORDER_HDR_LEN);
}

TEST(server_session_quic_loopback)
{
    loopback_t lb;
    memset(&g_vrec, 0, sizeof(g_vrec));
    g_vrec.ret = -1;
    g_lb_server_tweak = tweak_svr_log_debug; /* Phase 2b counts "sent ICMP" logs */
    loopback_setup(&lb, tweak_insecure_with_rejecting_verifier);
    g_lb_server_tweak = NULL;

    /* Phase 1: QUIC handshake + MASQUE tunnel setup (10 s ceiling for slow CI
     * runners). */
    loopback_pump_until(&lb, done_established, 10000);

    /* Local aliases keep phases 2 and 3 textually unchanged. */
    mqvpn_server_t *svr = lb.svr;
    mqvpn_client_t *cli = lb.cli;
    int svr_fd = lb.svr_fd, cli_fd = lb.cli_fd;
    void *svr_tctx = lb.svr_tctx, *cli_tctx = lb.cli_tctx;
    mqvpn_path_handle_t path_h = lb.path_h;

    /* Verify: on_socket_recv() accepts the client connection */
    ASSERT_EQ(g_client_connected_called, 1);
    /* Verify: tunnel_config_ready callback fires */
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    /* insecure=1: xquic never consults cb_cert_verify, so even a rejecting
     * verifier is never called (premise of cb_cert_verify's shape). */
    ASSERT_EQ(g_vrec.calls, 0);
    /* ...and the self-signed cert is not reported as a TLS failure either */
    ASSERT_EQ(g_cli_tls_fail_log_count, 0);
    ASSERT_EQ(g_cli_tunnel_closed_count, 0);
    /* Client assigned IP should be 10.0.0.2 (first allocation in /24) */
    ASSERT_EQ(g_cli_tunnel_info.assigned_ip[0], 10);
    ASSERT_EQ(g_cli_tunnel_info.assigned_ip[1], 0);
    ASSERT_EQ(g_cli_tunnel_info.assigned_ip[2], 0);
    ASSERT_EQ(g_cli_tunnel_info.assigned_ip[3], 2);

    /* Activate TUN: ESTABLISHED */
    mqvpn_client_set_tun_active(cli, 1, -1);
    ASSERT_EQ(mqvpn_client_get_state(cli), MQVPN_STATE_ESTABLISHED);

    /* Phase 2: set_tun_active sends packet output through tun_output */
    /* Build IPv4 packet destined for client's assigned IP */
    uint8_t tun_pkt[40];
    memset(tun_pkt, 0, sizeof(tun_pkt));
    tun_pkt[0] = 0x45; /* IPv4, IHL=5 */
    tun_pkt[2] = 0;
    tun_pkt[3] = 40; /* total length = 40 */
    tun_pkt[8] = 64; /* TTL */
    tun_pkt[9] = 17; /* UDP */
    /* Source: 8.8.8.8 */
    tun_pkt[12] = 8;
    tun_pkt[13] = 8;
    tun_pkt[14] = 8;
    tun_pkt[15] = 8;
    /* Destination: client's assigned IP */
    memcpy(tun_pkt + 16, g_cli_tunnel_info.assigned_ip, 4);

    int baseline = g_cli_tun_output_called;
    ASSERT_EQ(mqvpn_server_on_tun_packet(svr, tun_pkt, sizeof(tun_pkt)), MQVPN_OK);

    /* Pump to deliver the MASQUE DATAGRAM */
    for (int i = 0; i < 5000; i++) {
        drain_and_tick(svr, svr_tctx, cli, cli_tctx, path_h);
        if (g_cli_tun_output_called > baseline) break;
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd, .events = POLLIN},
        };
        int w = poll(pfds, 2, 5);
        i += (w == 0) ? 5 : 1;
    }
    ASSERT_EQ(g_cli_tun_output_called, baseline + 1);

    /* Phase 2b: DL TTL=1 is dropped; ICMP Time Exceeded via tun_output */
    uint8_t ttl1_pkt[40];
    memset(ttl1_pkt, 0, sizeof(ttl1_pkt));
    ttl1_pkt[0] = 0x45;
    ttl1_pkt[2] = 0;
    ttl1_pkt[3] = 40;
    ttl1_pkt[8] = 1; /* TTL = 1: expires */
    ttl1_pkt[9] = 17;
    ttl1_pkt[12] = 8;
    ttl1_pkt[13] = 8;
    ttl1_pkt[14] = 8;
    ttl1_pkt[15] = 8;
    memcpy(ttl1_pkt + 16, g_cli_tunnel_info.assigned_ip, 4);
    ipv4_set_csum(ttl1_pkt);

    int tun_baseline = g_tun_output_called;
    int cli_baseline = g_cli_tun_output_called;
    g_svr_icmp_sent_logs = 0;
    ASSERT_EQ(mqvpn_server_on_tun_packet(svr, ttl1_pkt, sizeof(ttl1_pkt)), MQVPN_OK);
    /* ICMP Time Exceeded should be sent via tun_output (not to client) */
    ASSERT_EQ(g_tun_output_called, tun_baseline + 1);
    ASSERT_EQ(g_svr_icmp_sent_logs, 1);

    /* An ICMP error (Dest Unreachable) with TTL 1 may draw no ICMP error: none
     * sent or logged, and no token taken, so the 9 the first Time Exceeded
     * left in the server's rate limiter all go to the next 9 that may. Never
     * more requests than tokens: the counts hold however the run is paused. */
    uint8_t err_pkt[48];
    memset(err_pkt, 0, sizeof(err_pkt));
    memcpy(err_pkt, ttl1_pkt, 20);
    err_pkt[3] = sizeof(err_pkt);
    err_pkt[9] = 1;  /* ICMP */
    err_pkt[20] = 3; /* Destination Unreachable */
    ipv4_set_csum(err_pkt);
    for (int i = 0; i < 20; i++)
        ASSERT_EQ(mqvpn_server_on_tun_packet(svr, err_pkt, sizeof(err_pkt)), MQVPN_OK);
    ASSERT_EQ(g_tun_output_called, tun_baseline + 1);
    for (int i = 0; i < 9; i++)
        ASSERT_EQ(mqvpn_server_on_tun_packet(svr, ttl1_pkt, sizeof(ttl1_pkt)), MQVPN_OK);
    ASSERT_EQ(g_tun_output_called, tun_baseline + 10);
    ASSERT_EQ(g_svr_icmp_sent_logs, 10);
    /* Client should NOT receive the expired packet */
    for (int i = 0; i < 30; i++) {
        drain_and_tick(svr, svr_tctx, cli, cli_tctx, path_h);
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd, .events = POLLIN},
        };
        poll(pfds, 2, 2);
    }
    ASSERT_EQ(g_cli_tun_output_called, cli_baseline);

    /* Phase 3: client disconnect releases the session */
    mqvpn_client_disconnect(cli);

    /* Pump to deliver CONNECTION_CLOSE to server */
    for (int i = 0; i < 5000; i++) {
        drain_and_tick(svr, svr_tctx, cli, cli_tctx, path_h);
        if (g_client_disconnected_called > 0) break;
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd, .events = POLLIN},
        };
        int w = poll(pfds, 2, 5);
        i += (w == 0) ? 5 : 1;
    }
    ASSERT_EQ(g_client_disconnected_called, 1);
    ASSERT_EQ(g_last_disconnected_session_id, g_last_session_id);

    loopback_teardown(&lb);
}

static void
tweak_subnet_25(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_subnet(cfg, "10.0.0.0/25"), MQVPN_OK);
}

static int
done_cli_got_60_bytes(loopback_t *lb)
{
    (void)lb;
    return g_cli_tun_output_len == 60;
}

/* 1500-byte UDP datagram src -> dst with a valid header: over every tunnel's
 * size, so it draws a Packet Too Big / Fragmentation Needed. */
static void
oversize_v4(uint8_t *p, const uint8_t *src, const uint8_t *dst)
{
    memset(p, 0, 1500);
    p[0] = 0x45;
    p[2] = 1500 >> 8;
    p[3] = 1500 & 0xFF;
    p[6] = 0x40; /* DF */
    p[8] = 64;
    p[9] = 17;
    memcpy(p + 12, src, 4);
    memcpy(p + 16, dst, 4);
    ipv4_set_csum(p);
}

/* A /25 pool (broadcast 10.0.0.127) with IPv6, client connected, TUN up. */
static void
icmp_fixture(loopback_t *lb)
{
    g_lb_server_tweak = tweak_subnet_25;
    g_lb_server_v6 = 1;
    loopback_setup(lb, NULL);
    g_lb_server_tweak = NULL;
    g_lb_server_v6 = 0;
    loopback_pump_until(lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(g_cli_tunnel_info.has_v6, 1);
    ASSERT_EQ(mqvpn_client_set_tun_active(lb->cli, 1, -1), MQVPN_OK);
}

/* 20 IPv4 and 20 IPv6 packets the server forwards to the client with TTL /
 * hop limit 1, then an ordinary 60-byte packet that marks the end. Returns
 * the Time Exceeded the client sent, and in *took_ms how long it all took. */
static int
client_time_exceeded_flood(loopback_t *lb, double *took_ms)
{
    uint8_t p4[40] = {0x45};
    p4[3] = sizeof(p4);
    p4[8] = 2;
    p4[9] = 17;
    memcpy(p4 + 12, (const uint8_t[]){8, 8, 8, 8}, 4);
    memcpy(p4 + 16, g_cli_tunnel_info.assigned_ip, 4);
    ipv4_set_csum(p4);
    uint8_t p6[48] = {0x60};
    p6[5] = 8;
    p6[6] = 17;
    p6[7] = 2;
    ASSERT_EQ(inet_pton(AF_INET6, "2001:db8::1", p6 + 8), 1);
    memcpy(p6 + 24, g_cli_tunnel_info.assigned_ip6, 16);
    uint8_t end[60] = {0x45};
    end[3] = sizeof(end);
    end[8] = 64;
    end[9] = 17;
    memcpy(end + 12, (const uint8_t[]){8, 8, 8, 8}, 4);
    memcpy(end + 16, g_cli_tunnel_info.assigned_ip, 4);
    ipv4_set_csum(end);

    double t0 = gap_now_ms();
    int base = g_cli_tun_output_called;
    for (int i = 0; i < 20; i++) {
        ASSERT_EQ(mqvpn_server_on_tun_packet(lb->svr, p4, sizeof(p4)), MQVPN_OK);
        ASSERT_EQ(mqvpn_server_on_tun_packet(lb->svr, p6, sizeof(p6)), MQVPN_OK);
    }
    ASSERT_EQ(mqvpn_server_on_tun_packet(lb->svr, end, sizeof(end)), MQVPN_OK);
    loopback_pump_until(lb, done_cli_got_60_bytes, 10000);
    ASSERT_EQ(g_cli_tun_output_len, 60);
    *took_ms = gap_now_ms() - t0;
    return g_cli_tun_output_called - base - 1;
}

/* The server sends no Dest Unreachable for its pool's broadcast address
 * (RFC 1812 4.3.2.7). Each end rate-limits its Time Exceeded and Dest
 * Unreachable (RFC 4443 2.4 (f)) apart from its Packet Too Big, so a flood of
 * the first leaves every Packet Too Big standing. A bucket is never asked for
 * more than it holds where an exact count is checked, except the client's
 * flood, which is counted on an attempt that ends inside one refill window. */
TEST(server_client_icmp_pool_broadcast_and_rate_limit)
{
    loopback_t lb;
    icmp_fixture(&lb);

    uint8_t p4[40] = {0x45};
    p4[3] = sizeof(p4);
    p4[8] = 64;
    p4[9] = 17;
    memcpy(p4 + 12, (const uint8_t[]){8, 8, 8, 8}, 4);
    memcpy(p4 + 16, (const uint8_t[]){10, 0, 0, 127}, 4);
    ipv4_set_csum(p4);
    int base = g_tun_output_called;
    ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, p4, sizeof(p4)), MQVPN_OK);
    ASSERT_EQ(g_tun_output_called, base);
    p4[19] = 100; /* an unused address of the pool does get one */
    ipv4_set_csum(p4);
    ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, p4, sizeof(p4)), MQVPN_OK);
    ASSERT_EQ(g_tun_output_called, base + 1);

    /* Server: 9 more Dest Unreachable use the rest of their bucket; 10 Packet
     * Too Big to the client right after all go out. */
    for (int i = 0; i < 9; i++)
        ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, p4, sizeof(p4)), MQVPN_OK);
    ASSERT_EQ(g_tun_output_called, base + 10);
    uint8_t big[1500];
    oversize_v4(big, (const uint8_t[]){8, 8, 8, 8}, g_cli_tunnel_info.assigned_ip);
    for (int i = 0; i < 10; i++)
        ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, big, sizeof(big)), MQVPN_OK);
    ASSERT_EQ(g_tun_output_called, base + 20);

    /* Client: of 40 Time Exceeded, both families draw on one bucket of 10
     * (MQVPN_PTB_RATE_LIMIT) a second. The count is exact only if no refill
     * fell inside the flood, so an attempt that took 900 ms or more (a paused
     * or loaded run) is repeated on a fresh fixture. */
    double took_ms[5];
    int time_exceeded = -1, attempt;
    for (attempt = 0; attempt < 5 && time_exceeded < 0; attempt++) {
        if (attempt > 0) {
            loopback_teardown(&lb);
            icmp_fixture(&lb);
        }
        int n = client_time_exceeded_flood(&lb, &took_ms[attempt]);
        if (took_ms[attempt] < 900) time_exceeded = n;
    }
    if (time_exceeded >= 0 && attempt > 1)
        printf("(%d slow attempt%s repeated) ", attempt - 1, attempt > 2 ? "s" : "");
    if (time_exceeded < 0) {
        printf("FAIL\n    %s:%d: no attempt ended inside one refill window "
               "(%.0f, %.0f, %.0f, %.0f, %.0f ms)\n",
               __FILE__, __LINE__, took_ms[0], took_ms[1], took_ms[2], took_ms[3],
               took_ms[4]);
        exit(1);
    }
    ASSERT_EQ(time_exceeded, 10);

    /* Client: 10 oversize packets from the client's TUN right after all get
     * their Packet Too Big. */
    oversize_v4(big, g_cli_tunnel_info.assigned_ip, (const uint8_t[]){8, 8, 8, 8});
    int cli_base = g_cli_tun_output_called;
    for (int i = 0; i < 10; i++)
        ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, big, sizeof(big)), MQVPN_OK);
    ASSERT_EQ(g_cli_tun_output_called, cli_base + 10);

    loopback_teardown(&lb);
}

/* A packet arriving on the server's TUN that draws an ICMP error: kind 0
 * expires (TTL / hop limit 1, to the client), kind 1 goes to an unused pool
 * address (Dest Unreachable), kind 2 is oversize (Packet Too Big, to the
 * client). Returns its length. */
static size_t
svr_icmp_trigger(uint8_t *p, int v6, int kind)
{
    size_t len = kind == 2 ? 1500 : v6 ? 48 : 40;
    memset(p, 0, len);
    if (!v6) {
        p[0] = 0x45;
        p[2] = (uint8_t)(len >> 8);
        p[3] = (uint8_t)len;
        p[8] = kind == 0 ? 1 : 64;
        p[9] = 17;
        memcpy(p + 12, (const uint8_t[]){8, 8, 8, 8}, 4);
        if (kind == 1)
            memcpy(p + 16, (const uint8_t[]){10, 0, 0, 100}, 4);
        else
            memcpy(p + 16, g_cli_tunnel_info.assigned_ip, 4);
        ipv4_set_csum(p);
    } else {
        p[0] = 0x60;
        p[4] = (uint8_t)((len - 40) >> 8);
        p[5] = (uint8_t)(len - 40);
        p[6] = 17;
        p[7] = kind == 0 ? 1 : 64;
        ASSERT_EQ(inet_pton(AF_INET6, "2001:db8::1", p + 8), 1);
        if (kind == 1)
            ASSERT_EQ(inet_pton(AF_INET6, "fd00::64", p + 24), 1);
        else
            memcpy(p + 24, g_cli_tunnel_info.assigned_ip6, 16);
    }
    return len;
}

/* Each kind of server ICMP error has its own bucket, in both families: with
 * the Time Exceeded / Dest Unreachable bucket emptied all 10 Packet Too Big go
 * out, and the other way round. A fresh session each time and exactly 10
 * requests to the untouched bucket, so the counts hold whatever the clock. */
TEST(server_icmp_bucket_per_kind)
{
    static uint8_t p[1500];
    for (int v6 = 0; v6 <= 1; v6++) {
        for (int ptb_first = 0; ptb_first <= 1; ptb_first++) {
            loopback_t lb;
            g_lb_server_v6 = 1;
            loopback_setup(&lb, NULL);
            g_lb_server_v6 = 0;
            loopback_pump_until(&lb, done_established, 10000);
            ASSERT_EQ(g_cli_tunnel_info.has_v6, 1);

            /* empty one bucket: 20 Time Exceeded / Dest Unreachable, or 10
             * Packet Too Big */
            int base = g_tun_output_called;
            for (int i = 0; i < (ptb_first ? 10 : 20); i++)
                ASSERT_EQ(mqvpn_server_on_tun_packet(
                              lb.svr, p, svr_icmp_trigger(p, v6, ptb_first ? 2 : i % 2)),
                          MQVPN_OK);
            ASSERT_EQ(g_tun_output_called >= base + 10, 1);

            /* the other kind still sends its full 10 */
            base = g_tun_output_called;
            for (int i = 0; i < 10; i++)
                ASSERT_EQ(mqvpn_server_on_tun_packet(
                              lb.svr, p, svr_icmp_trigger(p, v6, ptb_first ? i % 2 : 2)),
                          MQVPN_OK);
            ASSERT_EQ(g_tun_output_called, base + 10);
            loopback_teardown(&lb);
        }
    }
}

/* A client's bytes_tx in get_client_info (get_status) counts what the server
 * sent to it, not what it sent plus what it received. */
TEST(server_client_info_bytes_tx_is_sent_bytes)
{
    loopback_t lb;
    loopback_setup(&lb, NULL);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    mqvpn_client_set_tun_active(lb.cli, 1, -1);

    /* Upload only: 20 packets of 1000 bytes from the client's address. */
    uint8_t pkt[1000];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x45;
    pkt[2] = sizeof(pkt) >> 8;
    pkt[3] = sizeof(pkt) & 0xff;
    pkt[8] = 64;
    pkt[9] = 17;
    memcpy(pkt + 12, g_cli_tunnel_info.assigned_ip, 4);
    pkt[16] = 8;
    pkt[17] = 8;
    pkt[18] = 8;
    pkt[19] = 8;
    int baseline = g_tun_output_called;
    for (int k = 0; k < 20; k++)
        ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, pkt, sizeof(pkt)), MQVPN_OK);
    for (int i = 0; i < 5000 && g_tun_output_called < baseline + 20;) {
        drain_and_tick(lb.svr, lb.svr_tctx, lb.cli, lb.cli_tctx, lb.path_h);
        struct pollfd pfds[2] = {
            {.fd = lb.svr_fd, .events = POLLIN},
            {.fd = lb.cli_fd, .events = POLLIN},
        };
        int w = poll(pfds, 2, 5);
        i += (w == 0) ? 5 : 1;
    }
    ASSERT_EQ(g_tun_output_called, baseline + 20);

    mqvpn_client_info_t ci[2];
    int n = 0;
    ASSERT_EQ(mqvpn_server_get_client_info(lb.svr, ci, 2, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(ci[0].n_paths, 1);
    ASSERT_EQ(ci[0].bytes_rx >= 20 * sizeof(pkt), 1);
    ASSERT_EQ(ci[0].bytes_tx, ci[0].paths[0].bytes_tx);
    ASSERT_EQ(ci[0].bytes_rx, ci[0].paths[0].bytes_rx);
    ASSERT_EQ(ci[0].bytes_tx < ci[0].bytes_rx, 1);

    loopback_teardown(&lb);
}

/* ── Manual reconnect regression helpers ── */

/* Two-path variant of drain_and_tick: attributes each client transport's
 * packets to its own path handle. svr may be NULL (dead-server phase — with
 * no server there is nothing to deliver into, so its socket is left alone).
 * A NULL cli_tctx[k] means that leg is not in use. */
static void
drain_and_tick2(mqvpn_server_t *svr, void *svr_tctx, mqvpn_client_t *cli,
                void *const cli_tctx[2], const mqvpn_path_handle_t ph[2])
{
    if (svr) mqvpn_bind_posix_server_drain(svr_tctx, svr, 64);
    for (int k = 0; k < 2; k++) {
        if (!cli_tctx[k]) continue; /* single-path callers pass NULL */
        mqvpn_bind_posix_path_drain(cli_tctx[k], cli, ph[k], 64);
    }
    if (svr) mqvpn_server_tick(svr);
    mqvpn_client_tick(cli);
}


/* Re-entrancy probe for the manual-reconnect transaction: when armed, the
 * FIRST path_event fired inside mqvpn_client_connect()'s pre-start reset
 * re-enters connect() and disconnect() and records their results. The fence
 * must reject both with MQVPN_ERR_INVALID_ARG — without it the inner
 * connect() double-starts (conn ownership overwrite class) and the inner
 * disconnect() drives a CLOSED->CONNECTING resurrection. */
static mqvpn_client_t *g_reentry_cli = NULL;
static int g_reentry_armed = 0;
static int g_reentry_fired = 0;
static int g_reentry_connect_rc = 12345;
static int g_reentry_disconnect_rc = 12345;

/* Cancellation probe: when armed, reconnect_scheduled (fired AFTER a failed
 * start commits its outcome) calls disconnect() — the restored pre-fence
 * pattern "give up after the retry limit". Must return MQVPN_OK. */
static mqvpn_client_t *g_cancel_cli = NULL;
static int g_cancel_armed = 0;
static int g_cancel_fired = 0;
static int g_cancel_rc = 12345;

static void
cancel_probe_reconnect_scheduled(int delay_sec, void *user_ctx)
{
    (void)delay_sec;
    (void)user_ctx;
    if (!g_cancel_armed || g_cancel_fired || !g_cancel_cli) return;
    g_cancel_fired = 1;
    g_cancel_rc = mqvpn_client_disconnect(g_cancel_cli);
}

static void
reentry_probe_path_event(mqvpn_path_handle_t path, mqvpn_path_status_t status,
                         void *user_ctx)
{
    (void)path;
    (void)status;
    (void)user_ctx;
    if (!g_reentry_armed || g_reentry_fired || !g_reentry_cli) return;
    g_reentry_fired = 1;
    g_reentry_connect_rc = mqvpn_client_connect(g_reentry_cli);
    g_reentry_disconnect_rc = mqvpn_client_disconnect(g_reentry_cli);
}

static int
count_active_paths(mqvpn_client_t *cli)
{
    mqvpn_path_info_t pi[MQVPN_MAX_PATHS];
    int n = 0;
    if (mqvpn_client_get_paths(cli, pi, MQVPN_MAX_PATHS, &n) != MQVPN_OK) return -1;
    int active = 0;
    for (int i = 0; i < n; i++)
        if (pi[i].status == MQVPN_PATH_ACTIVE) active++;
    return active;
}

/* test_server_reconnect_manual_connect: mqvpn_client_connect() called from
 * RECONNECTING must run the same pre-start slot reset as the internal retry
 * (tick_reconnect) — regression for the manual path skipping
 * client_reset_paths_for_reconnect.
 *
 * Without the reset, the dead connection's slots keep stale xquic-side
 * bindings and ACTIVE state; the primary is force-written to VALIDATING by
 * the bootstrap either way, but a stale-ACTIVE SECONDARY is never
 * re-activated (activate_pending_paths is PENDING-only) — silent multipath
 * loss. Hence this test runs TWO loopback paths, and its discriminators are:
 *   (a) immediately after connect() returns, NO slot may still report
 *       public ACTIVE (reset moved both through CONN_RESET → PENDING;
 *       VALIDATING maps to public PENDING), and
 *   (b) after the re-connection settles, BOTH paths reach ACTIVE again.
 * The reconnect interval is set very high so the internal timer cannot fire
 * mid-test — only the manual connect() path is exercised. */
TEST(server_reconnect_manual_connect)
{
    reset_mocks();
    g_client_connected_called = 0;
    g_client_disconnected_called = 0;
    g_cli_tunnel_ready_called = 0;

    int svr_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    ASSERT_NE(svr_fd, -1);
    int cli_fd[2];
    cli_fd[0] = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    cli_fd[1] = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    ASSERT_NE(cli_fd[0], -1);
    ASSERT_NE(cli_fd[1], -1);

    struct sockaddr_in svr_addr, cli_addr[2];
    memset(&svr_addr, 0, sizeof(svr_addr));
    svr_addr.sin_family = AF_INET;
    svr_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(svr_fd, (struct sockaddr *)&svr_addr, sizeof(svr_addr)), 0);
    socklen_t alen = sizeof(svr_addr);
    getsockname(svr_fd, (struct sockaddr *)&svr_addr, &alen);

    for (int k = 0; k < 2; k++) {
        memset(&cli_addr[k], 0, sizeof(cli_addr[k]));
        cli_addr[k].sin_family = AF_INET;
        cli_addr[k].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ASSERT_EQ(bind(cli_fd[k], (struct sockaddr *)&cli_addr[k], sizeof(cli_addr[k])),
                  0);
        alen = sizeof(cli_addr[k]);
        getsockname(cli_fd[k], (struct sockaddr *)&cli_addr[k], &alen);
    }

    /* Server #1 */
    mqvpn_config_t *svr_cfg = make_server_config();
    mqvpn_config_set_multipath(svr_cfg, 1);
    mqvpn_server_callbacks_t svr_cbs = MQVPN_SERVER_CALLBACKS_INIT;
    svr_cbs.tun_output = mock_tun_output;
    svr_cbs.tunnel_config_ready = mock_tunnel_config_ready;
    svr_cbs.on_client_connected = mock_on_client_connected;
    svr_cbs.on_client_disconnected = mock_on_client_disconnected;
    mqvpn_server_t *svr = mqvpn_server_new(svr_cfg, &svr_cbs, NULL);
    ASSERT_NOT_NULL(svr);
    mqvpn_config_free(svr_cfg);
    void *svr_tctx = NULL;
    mqvpn_bind_posix_opts_t svr_bopts = {0};
    svr_bopts.struct_size = sizeof(svr_bopts);
    svr_bopts.udp_gso = 1;
    svr_bopts.socket_buf_bytes = -1;
    snprintf(svr_bopts.tag, sizeof(svr_bopts.tag), "server");
    ASSERT_EQ(mqvpn_bind_posix_server_new(svr_fd, &svr_bopts, &svr_tctx), MQVPN_OK);
    /* The core talks to the recorder, which forwards to the bind; the pump
     * still drains RX through the bind ctx directly. This connection is
     * killed and re-established below, so it is the only in-process fixture
     * that sees TWO accepts — i.e. the only place the "unique scope per
     * accepted connection" half of the contract is observable. */
    static scope_rec_t g_rec;
    scope_rec_init(&g_rec, svr_tctx);
    ASSERT_EQ(mqvpn_server_set_transport(svr, scope_rec_ops(), &g_rec,
                                         (struct sockaddr *)&svr_addr, sizeof(svr_addr)),
              MQVPN_OK);
    ASSERT_EQ(mqvpn_server_start(svr), MQVPN_OK);

    /* Client: two loopback paths, reconnect armed with a huge interval so
     * only the MANUAL connect() can ever restart the connection. */
    mqvpn_config_t *cli_cfg = mqvpn_config_new();
    mqvpn_config_set_server(cli_cfg, "127.0.0.1", ntohs(svr_addr.sin_port));
    mqvpn_config_set_insecure(cli_cfg, 1);
    mqvpn_config_set_multipath(cli_cfg, 1);
    mqvpn_config_set_reconnect(cli_cfg, 1, 3600);
    mqvpn_config_set_log_level(cli_cfg, MQVPN_LOG_ERROR);
    mqvpn_client_callbacks_t cli_cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cli_cbs.tun_output = mock_cli_tun_output;
    cli_cbs.tunnel_config_ready = mock_cli_tunnel_ready;
    cli_cbs.path_event = reentry_probe_path_event;
    mqvpn_client_t *cli = mqvpn_client_new(cli_cfg, &cli_cbs, NULL);
    ASSERT_NOT_NULL(cli);
    mqvpn_config_free(cli_cfg);
    g_reentry_cli = cli;
    g_reentry_armed = 0;
    g_reentry_fired = 0;
    g_reentry_connect_rc = g_reentry_disconnect_rc = 12345;

    mqvpn_path_handle_t ph[2];
    void *cli_tctx[2] = {NULL, NULL};
    for (int k = 0; k < 2; k++) {
        mqvpn_path_desc_t desc;
        memset(&desc, 0, sizeof(desc));
        desc.struct_size = sizeof(desc);
        memcpy(desc.local_addr, &cli_addr[k], sizeof(cli_addr[k]));
        desc.local_addr_len = sizeof(cli_addr[k]);
        mqvpn_bind_posix_opts_t cli_bopts = {0};
        cli_bopts.struct_size = sizeof(cli_bopts);
        cli_bopts.udp_gso = 1;
        cli_bopts.socket_buf_bytes = -1;
        ASSERT_EQ(mqvpn_bind_posix_path_new(cli_fd[k], &cli_bopts, &cli_tctx[k]),
                  MQVPN_OK);
        ph[k] = mqvpn_client_add_path(cli, &desc, mqvpn_bind_posix_path_ops(),
                                      cli_tctx[k], NULL);
        ASSERT_NE(ph[k], (mqvpn_path_handle_t)-1);
    }
    mqvpn_client_set_server_addr(cli, (struct sockaddr *)&svr_addr, sizeof(svr_addr));
    ASSERT_EQ(mqvpn_client_connect(cli), MQVPN_OK);

    /* Phase 1a: establish (tunnel_ready fires). */
    for (int elapsed = 0; elapsed < 15000;) {
        drain_and_tick2(svr, svr_tctx, cli, cli_tctx, ph);
        if (g_cli_tunnel_ready_called > 0) break;
        struct pollfd pfds[3] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd[0], .events = POLLIN},
            {.fd = cli_fd[1], .events = POLLIN},
        };
        int w = poll(pfds, 3, 20);
        elapsed += (w == 0) ? 20 : 1;
    }
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);

    /* TUN up -> ESTABLISHED. Path-validation confirmation only runs in
     * ESTABLISHED (tick_path_recovery gates on it), so without this the
     * secondary parks in VALIDATING forever. */
    mqvpn_client_set_tun_active(cli, 1, -1);

    /* Phase 1b: both paths reach ACTIVE. */
    for (int elapsed = 0; elapsed < 15000;) {
        drain_and_tick2(svr, svr_tctx, cli, cli_tctx, ph);
        if (count_active_paths(cli) == 2) break;
        struct pollfd pfds[3] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd[0], .events = POLLIN},
            {.fd = cli_fd[1], .events = POLLIN},
        };
        int w = poll(pfds, 3, 20);
        elapsed += (w == 0) ? 20 : 1;
    }
    ASSERT_EQ(count_active_paths(cli), 2);

    /* Phase 2: kill the connection via the test hook — xquic's real local
     * close minus the disconnect bookkeeping lands in cb_h3_conn_close
     * exactly like a peer-initiated death and arms the reconnect. (Nothing
     * else kills a loopback conn inside a unit-test budget: the QUIC idle
     * timeout is a fixed 120 s and a destroyed server engine sends no
     * CONNECTION_CLOSE.) The server stays up, sees the close, and is ready
     * for the manual re-connection. */
    ASSERT_EQ(mqvpn_client_test_kill_conn(cli), 0);
    for (int elapsed = 0; elapsed < 15000;) {
        drain_and_tick2(svr, svr_tctx, cli, cli_tctx, ph);
        if (mqvpn_client_get_state(cli) == MQVPN_STATE_RECONNECTING) break;
        struct pollfd pfds[3] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd[0], .events = POLLIN},
            {.fd = cli_fd[1], .events = POLLIN},
        };
        int w = poll(pfds, 3, 20);
        elapsed += (w == 0) ? 20 : 1;
    }
    ASSERT_EQ(mqvpn_client_get_state(cli), MQVPN_STATE_RECONNECTING);
    /* Platform contract: TUN goes down on RECONNECTING (mirrors the
     * cb_state_changed handlers in the real platform layers). */
    mqvpn_client_set_tun_active(cli, 0, -1);

    /* Precondition of the regression: the dead connection's slots still
     * report ACTIVE (nothing resets them until a reconnect starts). If a
     * future change clears them at conn close, this fixture must be
     * reworked — fail loudly instead of passing vacuously. */
    ASSERT_EQ(count_active_paths(cli), 2);

    /* Phase 3: MANUAL reconnect against the same live server. The armed
     * probe re-enters connect()+disconnect() from the FIRST path_event of
     * the pre-start reset; the fence must reject both, and the outer
     * transaction must complete untouched. */
    g_reentry_armed = 1;
    ASSERT_EQ(mqvpn_client_connect(cli), MQVPN_OK);
    g_reentry_armed = 0;
    ASSERT_EQ(g_reentry_fired, 1);
    ASSERT_EQ(g_reentry_connect_rc, MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(g_reentry_disconnect_rc, MQVPN_ERR_INVALID_ARG);
    /* The pending internal retry must be disarmed by the successful manual
     * start (no second connection on top of this one). */
    ASSERT_EQ(mqvpn_client_test_get_reconnect_scheduled_us(cli), 0);
    /* Discriminator (a): the reset ran BEFORE the start — no slot may still
     * carry the dead connection's ACTIVE state at this instant. (VALIDATING
     * maps to public PENDING, so a fresh bootstrap never shows ACTIVE
     * before any packet exchange.) */
    ASSERT_EQ(count_active_paths(cli), 0);

    /* Phase 4: discriminator (b) — full multipath must come back: both
     * paths ACTIVE on the NEW connection, tunnel re-established. */
    for (int elapsed = 0; elapsed < 20000;) {
        drain_and_tick2(svr, svr_tctx, cli, cli_tctx, ph);
        if (g_cli_tunnel_ready_called >= 2) break;
        struct pollfd pfds[3] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd[0], .events = POLLIN},
            {.fd = cli_fd[1], .events = POLLIN},
        };
        int w = poll(pfds, 3, 20);
        elapsed += (w == 0) ? 20 : 1;
    }
    ASSERT_EQ(g_cli_tunnel_ready_called, 2);

    /* TUN up again on the new tunnel (same reason as phase 1a). */
    mqvpn_client_set_tun_active(cli, 1, -1);

    for (int elapsed = 0; elapsed < 20000;) {
        drain_and_tick2(svr, svr_tctx, cli, cli_tctx, ph);
        if (count_active_paths(cli) == 2) break;
        struct pollfd pfds[3] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd[0], .events = POLLIN},
            {.fd = cli_fd[1], .events = POLLIN},
        };
        int w = poll(pfds, 3, 20);
        elapsed += (w == 0) ? 20 : 1;
    }
    ASSERT_EQ(count_active_paths(cli), 2);

    /* Cleanup: destroy finalises every transport ctx (including the
     * recorder's inner bind ctx, via the recorder's own release), so the
     * scope assertions below read the final state and the fds close after. */
    g_reentry_cli = NULL;
    mqvpn_client_destroy(cli);
    mqvpn_server_destroy(svr);
    close(svr_fd);
    close(cli_fd[0]);
    close(cli_fd[1]);

    /* Scope contract across TWO accepts: the kill/reconnect above makes the
     * server accept a second connection, so a core that handed out one
     * sticky scope for the whole server (or reused the dead connection's)
     * fails here and nowhere else. */
    ASSERT_EQ(g_rec.n_seen, 2);
    ASSERT_NE(g_rec.seen[0], g_rec.seen[1]);
    ASSERT_EQ(g_rec.n_released, 2);
    for (int i = 0; i < g_rec.n_released; i++)
        ASSERT_NE(g_rec.released[i], 0u);     /* release_scope(0) is never called */
    ASSERT_EQ(g_rec.inner_released, 1);       /* the shared release ran ... */
    ASSERT_EQ(g_rec.released_after_inner, 0); /* ... after every scope */
    ASSERT_EQ(g_rec.sends_after_release, 0);
}

/* test_server_reconnect_manual_failure_rearm: a manual connect() from
 * RECONNECTING that FAILS to start (here: the only path was removed, so the
 * primary-readiness guard in cli_start_connection trips) must re-arm the
 * automatic retry it disarmed on entry. Without the re-arm the client is
 * stranded: state stays RECONNECTING with a zero timer, tick_reconnect never
 * fires again, and no later event restarts the connection. */
TEST(server_reconnect_manual_failure_rearm)
{
    reset_mocks();
    g_client_connected_called = 0;
    g_client_disconnected_called = 0;
    g_cli_tunnel_ready_called = 0;

    int svr_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    /* Single-path variant. Only cli_fd[0] is bound, polled and closed;
     * drain_and_tick2 skips the second leg on a NULL ctx, not on an fd. */
    int cli_fd[2] = {socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0), -1};
    ASSERT_NE(svr_fd, -1);
    ASSERT_NE(cli_fd[0], -1);

    struct sockaddr_in svr_addr, cli_addr;
    memset(&svr_addr, 0, sizeof(svr_addr));
    svr_addr.sin_family = AF_INET;
    svr_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(svr_fd, (struct sockaddr *)&svr_addr, sizeof(svr_addr)), 0);
    socklen_t alen = sizeof(svr_addr);
    getsockname(svr_fd, (struct sockaddr *)&svr_addr, &alen);
    memset(&cli_addr, 0, sizeof(cli_addr));
    cli_addr.sin_family = AF_INET;
    cli_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(cli_fd[0], (struct sockaddr *)&cli_addr, sizeof(cli_addr)), 0);
    alen = sizeof(cli_addr);
    getsockname(cli_fd[0], (struct sockaddr *)&cli_addr, &alen);

    mqvpn_config_t *svr_cfg = make_server_config();
    mqvpn_server_callbacks_t svr_cbs = MQVPN_SERVER_CALLBACKS_INIT;
    svr_cbs.tun_output = mock_tun_output;
    svr_cbs.tunnel_config_ready = mock_tunnel_config_ready;
    svr_cbs.on_client_connected = mock_on_client_connected;
    svr_cbs.on_client_disconnected = mock_on_client_disconnected;
    mqvpn_server_t *svr = mqvpn_server_new(svr_cfg, &svr_cbs, NULL);
    ASSERT_NOT_NULL(svr);
    mqvpn_config_free(svr_cfg);
    void *svr_tctx = NULL;
    mqvpn_bind_posix_opts_t svr_bopts = {0};
    svr_bopts.struct_size = sizeof(svr_bopts);
    svr_bopts.udp_gso = 1;
    svr_bopts.socket_buf_bytes = -1;
    snprintf(svr_bopts.tag, sizeof(svr_bopts.tag), "server");
    ASSERT_EQ(mqvpn_bind_posix_server_new(svr_fd, &svr_bopts, &svr_tctx), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_set_transport(svr, mqvpn_bind_posix_server_ops(), svr_tctx,
                                         (struct sockaddr *)&svr_addr, sizeof(svr_addr)),
              MQVPN_OK);
    ASSERT_EQ(mqvpn_server_start(svr), MQVPN_OK);

    mqvpn_config_t *cli_cfg = mqvpn_config_new();
    mqvpn_config_set_server(cli_cfg, "127.0.0.1", ntohs(svr_addr.sin_port));
    mqvpn_config_set_insecure(cli_cfg, 1);
    mqvpn_config_set_reconnect(cli_cfg, 1, 3600);
    mqvpn_config_set_log_level(cli_cfg, MQVPN_LOG_ERROR);
    mqvpn_client_callbacks_t cli_cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cli_cbs.tun_output = mock_cli_tun_output;
    cli_cbs.tunnel_config_ready = mock_cli_tunnel_ready;
    cli_cbs.reconnect_scheduled = cancel_probe_reconnect_scheduled;
    mqvpn_client_t *cli = mqvpn_client_new(cli_cfg, &cli_cbs, NULL);
    ASSERT_NOT_NULL(cli);
    mqvpn_config_free(cli_cfg);
    g_cancel_cli = cli;
    g_cancel_armed = 0;
    g_cancel_fired = 0;
    g_cancel_rc = 12345;

    mqvpn_path_handle_t ph[2];
    mqvpn_path_desc_t desc;
    memset(&desc, 0, sizeof(desc));
    desc.struct_size = sizeof(desc);
    memcpy(desc.local_addr, &cli_addr, sizeof(cli_addr));
    desc.local_addr_len = sizeof(cli_addr);
    void *cli_tctx[2] = {NULL, NULL};
    mqvpn_bind_posix_opts_t cli_bopts = {0};
    cli_bopts.struct_size = sizeof(cli_bopts);
    cli_bopts.udp_gso = 1;
    cli_bopts.socket_buf_bytes = -1;
    ASSERT_EQ(mqvpn_bind_posix_path_new(cli_fd[0], &cli_bopts, &cli_tctx[0]), MQVPN_OK);
    ph[0] =
        mqvpn_client_add_path(cli, &desc, mqvpn_bind_posix_path_ops(), cli_tctx[0], NULL);
    ph[1] = -1;
    ASSERT_NE(ph[0], (mqvpn_path_handle_t)-1);
    mqvpn_client_set_server_addr(cli, (struct sockaddr *)&svr_addr, sizeof(svr_addr));
    ASSERT_EQ(mqvpn_client_connect(cli), MQVPN_OK);

    for (int elapsed = 0; elapsed < 15000;) {
        drain_and_tick2(svr, svr_tctx, cli, cli_tctx, ph);
        if (g_cli_tunnel_ready_called > 0) break;
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd[0], .events = POLLIN},
        };
        int w = poll(pfds, 2, 20);
        elapsed += (w == 0) ? 20 : 1;
    }
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    /* TUN up -> ESTABLISHED: the RECONNECTING transition is only valid from
     * ESTABLISHED (a TUNNEL_READY conn death takes the CLOSED edge). */
    mqvpn_client_set_tun_active(cli, 1, -1);

    ASSERT_EQ(mqvpn_client_test_kill_conn(cli), 0);
    for (int elapsed = 0; elapsed < 15000;) {
        drain_and_tick2(svr, svr_tctx, cli, cli_tctx, ph);
        if (mqvpn_client_get_state(cli) == MQVPN_STATE_RECONNECTING) break;
        struct pollfd pfds[2] = {
            {.fd = svr_fd, .events = POLLIN},
            {.fd = cli_fd[0], .events = POLLIN},
        };
        int w = poll(pfds, 2, 20);
        elapsed += (w == 0) ? 20 : 1;
    }
    ASSERT_EQ(mqvpn_client_get_state(cli), MQVPN_STATE_RECONNECTING);
    ASSERT_NE(mqvpn_client_test_get_reconnect_scheduled_us(cli), 0);

    /* Remove the only path — the manual connect below cannot start (primary
     * readiness guard) and must re-arm the retry it disarmed. */
    ASSERT_EQ(mqvpn_client_remove_path(cli, ph[0]), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_connect(cli), MQVPN_ERR_ENGINE);
    ASSERT_EQ(mqvpn_client_get_state(cli), MQVPN_STATE_RECONNECTING);
    ASSERT_NE(mqvpn_client_test_get_reconnect_scheduled_us(cli), 0);

    /* Cancellation from reconnect_scheduled: the callback fires after the
     * failed outcome is committed (fence already lowered), so an embedder
     * giving up on retries by calling disconnect() there must get MQVPN_OK
     * and land in CLOSED — the pre-fence behavior, pinned here so the
     * re-entrancy fence can never grow back over this window. */
    g_cancel_armed = 1;
    ASSERT_EQ(mqvpn_client_connect(cli), MQVPN_ERR_ENGINE);
    g_cancel_armed = 0;
    ASSERT_EQ(g_cancel_fired, 1);
    ASSERT_EQ(g_cancel_rc, MQVPN_OK);
    ASSERT_EQ(mqvpn_client_get_state(cli), MQVPN_STATE_CLOSED);

    g_cancel_cli = NULL;
    mqvpn_client_destroy(cli);
    mqvpn_server_destroy(svr);
    close(svr_fd);
    close(cli_fd[0]);
}

static void
tweak_reconnect_hourly(mqvpn_config_t *cfg)
{
    mqvpn_config_set_reconnect(cfg, 1, 3600);
}

static int
done_client_reconnecting(loopback_t *lb)
{
    return mqvpn_client_get_state(lb->cli) == MQVPN_STATE_RECONNECTING;
}

/* The connection can end while the client is TUNNEL_READY, before its
 * platform calls mqvpn_client_set_tun_active(): an embedder may activate the
 * TUN after tunnel_config_ready returns, as this harness does, and Android
 * stays there when it fails to create the TUN until its queued disconnect
 * runs. The client reconnects, as it does from AUTHENTICATING or
 * ESTABLISHED. */
TEST(client_conn_lost_in_tunnel_ready_reconnects)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_reconnect_hourly);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_TUNNEL_READY);

    ASSERT_EQ(mqvpn_client_test_kill_conn(lb.cli), 0);
    loopback_pump_until(&lb, done_client_reconnecting, 5000);
    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_RECONNECTING);

    loopback_teardown(&lb);
}

/* A 1000-byte IPv4/UDP packet from the client's current tunnel address. */
static void
uplink_pkt(uint8_t pkt[1000])
{
    memset(pkt, 0, 1000);
    pkt[0] = 0x45;
    pkt[2] = 1000 >> 8;
    pkt[3] = 1000 & 0xff;
    pkt[8] = 64;
    pkt[9] = 17;
    memcpy(pkt + 12, g_cli_tunnel_info.assigned_ip, 4);
    memset(pkt + 16, 8, 4);
}

static int
done_never(loopback_t *lb)
{
    (void)lb;
    return 0;
}

static int
done_second_tunnel(loopback_t *lb)
{
    (void)lb;
    return g_cli_tunnel_ready_called >= 2;
}

static int g_tun_output_want;

static int
done_server_tun_output(loopback_t *lb)
{
    (void)lb;
    return g_tun_output_called >= g_tun_output_want;
}

/* A connection can die while its send queue is full and the client has
 * stopped taking TUN packets (all paths dead under load). xquic announces
 * free send space only on a connection whose own send failed, so the next
 * connection must not inherit that stop: the uplink resumes once its tunnel
 * is up. */
TEST(client_reconnect_clears_backpressure)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_reconnect_hourly);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    mqvpn_client_set_tun_active(lb.cli, 1, -1);
    /* Without the datagram queue, which takes what xquic refuses (tested in
     * client_reconnect_drops_dgram_queue). */
    ASSERT_EQ(mqvpn_client_test_set_dgram_fq(lb.cli, 0), 0);

    /* No pump: nothing leaves xquic's send queue, so it fills. */
    uint8_t pkt[1000];
    uplink_pkt(pkt);
    int rc = MQVPN_OK;
    for (int k = 0; k < 100000 && rc == MQVPN_OK; k++)
        rc = mqvpn_client_on_tun_packet(lb.cli, pkt, sizeof(pkt));
    ASSERT_EQ(rc, MQVPN_ERR_AGAIN);
    mqvpn_interest_t in;
    ASSERT_EQ(mqvpn_client_get_interest(lb.cli, &in), MQVPN_OK);
    ASSERT_EQ(in.tun_readable, 0);

    /* The connection dies before the queue drains. */
    ASSERT_EQ(mqvpn_client_test_kill_conn(lb.cli), 0);
    loopback_pump_until(&lb, done_client_reconnecting, 5000);
    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_RECONNECTING);
    mqvpn_client_set_tun_active(lb.cli, 0, -1); /* the platforms drop the TUN here */

    ASSERT_EQ(mqvpn_client_connect(lb.cli), MQVPN_OK);
    loopback_pump_until(&lb, done_second_tunnel, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 2);
    mqvpn_client_set_tun_active(lb.cli, 1, -1);
    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_ESTABLISHED);
    loopback_pump_until(&lb, done_never, 500); /* any write notify xquic sends */

    ASSERT_EQ(mqvpn_client_get_interest(lb.cli, &in), MQVPN_OK);
    ASSERT_EQ(in.tun_readable, 1);
    uplink_pkt(pkt);
    g_tun_output_want = g_tun_output_called + 1;
    ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, pkt, sizeof(pkt)), MQVPN_OK);
    loopback_pump_until(&lb, done_server_tun_output, 5000);
    ASSERT_EQ(g_tun_output_called, g_tun_output_want);

    loopback_teardown(&lb);
}

/* With the datagram queue the client keeps reading the TUN when xquic's send
 * queue is full: the queue takes the packets and drops from the largest flow
 * once full. A connection that dies then must not hand its queued packets to
 * the next one: the new connection starts with an empty queue and its uplink
 * works. */
TEST(client_reconnect_drops_dgram_queue)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_reconnect_hourly);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    mqvpn_client_set_tun_active(lb.cli, 1, -1);

    /* No pump: xquic's send queue fills, then the datagram queue. */
    uint8_t pkt[1000];
    uplink_pkt(pkt);
    for (int k = 0; k < 2000; k++)
        ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, pkt, sizeof(pkt)), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_test_dgram_fq_dropped(lb.cli) > 0, 1);
    mqvpn_interest_t in;
    ASSERT_EQ(mqvpn_client_get_interest(lb.cli, &in), MQVPN_OK);
    ASSERT_EQ(in.tun_readable, 1);

    ASSERT_EQ(mqvpn_client_test_kill_conn(lb.cli), 0);
    loopback_pump_until(&lb, done_client_reconnecting, 5000);
    ASSERT_EQ(mqvpn_client_get_state(lb.cli), MQVPN_STATE_RECONNECTING);
    mqvpn_client_set_tun_active(lb.cli, 0, -1);

    ASSERT_EQ(mqvpn_client_connect(lb.cli), MQVPN_OK);
    loopback_pump_until(&lb, done_second_tunnel, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 2);
    mqvpn_client_set_tun_active(lb.cli, 1, -1);
    ASSERT_EQ(mqvpn_client_test_dgram_fq_dropped(lb.cli), 0);

    uplink_pkt(pkt);
    g_tun_output_want = g_tun_output_called + 1;
    ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, pkt, sizeof(pkt)), MQVPN_OK);
    loopback_pump_until(&lb, done_server_tun_output, 5000);
    ASSERT_EQ(g_tun_output_called, g_tun_output_want);

    loopback_teardown(&lb);
}

/* The packets the server's datagram queue drops count in the session's
 * dropped figure, as the ones xquic refused did before the queue. */
TEST(server_dgram_queue_drops_counted)
{
    loopback_t lb;
    loopback_setup(&lb, NULL);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    uint32_t off = g_cli_tunnel_info.assigned_ip[3]; /* pool 10.0.0.0/24 */
    ASSERT_EQ(mqvpn_server_test_dgram_dropped(lb.svr, off), 0);

    /* No pump: xquic's send queue fills, then the datagram queue. */
    uint8_t pkt[1000];
    uplink_pkt(pkt);
    memcpy(pkt + 16, pkt + 12, 4);
    memset(pkt + 12, 8, 4);
    for (int k = 0; k < 2000; k++)
        ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, pkt, sizeof(pkt)), MQVPN_OK);
    int64_t dropped = mqvpn_server_test_dgram_dropped(lb.svr, off);
    /* 2000 sent, at most 256 in xquic and 262 (256 KiB) in the queue */
    ASSERT_EQ(dropped >= 2000 - 256 - 262 && dropped < 2000, 1);

    loopback_teardown(&lb);
}

/* ── Datagram dispatch on the Context ID ── */

/* One loopback tunnel; then one HTTP Datagram of the given Context ID goes to
 * the server's receive callback. ip_off is where the inner IPv4 packet starts
 * in payload (SIZE_MAX: none); its source is set to the client's tunnel
 * address, known once the tunnel is up. Returns how many packets reached the
 * TUN. */
static int
ctx_dgram_run(mqvpn_reorder_mode_t cli_mode, mqvpn_reorder_mode_t svr_mode,
              uint64_t ctx_id, uint8_t *payload, size_t len, size_t ip_off,
              mqvpn_reorder_stats_t *before, mqvpn_reorder_stats_t *after)
{
    loopback_t lb;
    g_lb_server_reorder = svr_mode;
    loopback_setup(&lb, cli_mode == MQVPN_REORDER_ON ? tweak_reorder_on : NULL);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    uint32_t off = g_cli_tunnel_info.assigned_ip[3]; /* pool 10.0.0.0/24 */
    if (ip_off != SIZE_MAX)
        memcpy(payload + ip_off + 12, g_cli_tunnel_info.assigned_ip, 4);
    ASSERT_EQ(mqvpn_server_get_reorder_stats(lb.svr, before), 0);
    int calls = g_tun_output_called;
    ASSERT_EQ(mqvpn_server_test_dgram_read(lb.svr, off, ctx_id, payload, len), 0);
    int n = g_tun_output_called - calls;
    ASSERT_EQ(mqvpn_server_get_reorder_stats(lb.svr, after), 0);
    loopback_teardown(&lb);
    g_lb_server_reorder = MQVPN_REORDER_OFF;
    return n;
}

/* [flags][seq48][1000-byte IPv4/UDP packet] for Context ID 2 */
static size_t
ctx2_payload(uint8_t *buf, uint64_t seq)
{
    uint8_t pkt[1000];
    uplink_pkt(pkt);
    mqvpn_reorder_wire_encode(buf, 0, seq);
    memcpy(buf + MQVPN_REORDER_HDR_LEN, pkt, sizeof(pkt));
    return MQVPN_REORDER_HDR_LEN + sizeof(pkt);
}

TEST(server_ctx2_registered_delivered)
{
    mqvpn_reorder_stats_t b, a;
    uint8_t buf[MQVPN_REORDER_HDR_LEN + 1000];
    size_t n = ctx2_payload(buf, 0);
    ASSERT_EQ(ctx_dgram_run(MQVPN_REORDER_ON, MQVPN_REORDER_ON, MQVPN_CTX_REORDER, buf, n,
                            MQVPN_REORDER_HDR_LEN, &b, &a),
              1);
    ASSERT_EQ(a.delivered_count, b.delivered_count + 1);
}

TEST(server_ctx2_unregistered_dropped)
{
    /* server Reorder on, the client did not advertise it */
    mqvpn_reorder_stats_t b, a;
    uint8_t buf[MQVPN_REORDER_HDR_LEN + 1000];
    size_t n = ctx2_payload(buf, 0);
    ASSERT_EQ(ctx_dgram_run(MQVPN_REORDER_OFF, MQVPN_REORDER_ON, MQVPN_CTX_REORDER, buf,
                            n, MQVPN_REORDER_HDR_LEN, &b, &a),
              0);
    ASSERT_EQ(memcmp(&a, &b, sizeof(a)), 0);
}

TEST(server_ctx0_non_ip_dropped)
{
    /* an old v1 frame: type 0x01, flags, seq48, then the packet */
    mqvpn_reorder_stats_t b, a;
    uint8_t buf[8 + 1000] = {0x01};
    uint8_t pkt[1000];
    uplink_pkt(pkt);
    memcpy(buf + 8, pkt, sizeof(pkt));
    ASSERT_EQ(ctx_dgram_run(MQVPN_REORDER_ON, MQVPN_REORDER_ON, MQVPN_CTX_IP, buf,
                            sizeof(buf), 8, &b, &a),
              0);
    ASSERT_EQ(memcmp(&a, &b, sizeof(a)), 0);
}

TEST(server_ctx2_short_dropped)
{
    mqvpn_reorder_stats_t b, a;
    uint8_t buf[MQVPN_REORDER_HDR_LEN - 1] = {0};
    ASSERT_EQ(ctx_dgram_run(MQVPN_REORDER_ON, MQVPN_REORDER_ON, MQVPN_CTX_REORDER, buf,
                            sizeof(buf), SIZE_MAX, &b, &a),
              0);
    ASSERT_EQ(memcmp(&a, &b, sizeof(a)), 0);
}

/* ── Context ID 4: redundant-copy dedup ── */

static void
tweak_redundant_dedup(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_redundant(cfg, 1, NULL, 0), MQVPN_OK);
}

static void
tweak_redundant_dedup_reconnect(mqvpn_config_t *cfg)
{
    tweak_redundant_dedup(cfg);
    mqvpn_config_set_reconnect(cfg, 1, 3600);
}

static void
tweak_redundant_no_dedup(mqvpn_config_t *cfg)
{
    tweak_redundant_dedup(cfg);
    ASSERT_EQ(mqvpn_config_set_redundant_dedup(cfg, 0), MQVPN_OK);
}

static void
tweak_server_dedup_off(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_redundant_dedup(cfg, 0), MQVPN_OK);
}

/* [seq32][1000-byte IPv4/UDP packet from the client's tunnel address] */
static size_t
ctx4_payload(uint8_t *buf, uint32_t seq)
{
    uint8_t pkt[1000];
    uplink_pkt(pkt);
    buf[0] = (uint8_t)(seq >> 24);
    buf[1] = (uint8_t)(seq >> 16);
    buf[2] = (uint8_t)(seq >> 8);
    buf[3] = (uint8_t)seq;
    memcpy(buf + MQVPN_DEDUP_HDR_LEN, pkt, sizeof(pkt));
    return MQVPN_DEDUP_HDR_LEN + sizeof(pkt);
}

/* The one client's dedup counters, as get_status reports them. */
static void
dedup_counters(loopback_t *lb, uint64_t *dropped, uint64_t *too_old)
{
    mqvpn_internal_client_dedup_t d[2];
    int n = 0;
    ASSERT_EQ(mqvpn_server_get_client_dedup(lb->svr, d, 2, &n), 0);
    ASSERT_EQ(n, 1);
    *dropped = d[0].dedup_dropped;
    *too_old = d[0].dedup_too_old;
}

/* Feeds Context ID 4 payload `seq` to the server; returns what reached the TUN. */
static int
ctx4_feed(loopback_t *lb, uint32_t seq)
{
    uint8_t buf[MQVPN_DEDUP_HDR_LEN + 1000];
    size_t n = ctx4_payload(buf, seq);
    int calls = g_tun_output_called;
    ASSERT_EQ(mqvpn_server_test_dgram_read(lb->svr, g_cli_tunnel_info.assigned_ip[3],
                                           MQVPN_CTX_DEDUP, buf, n),
              0);
    return g_tun_output_called - calls;
}

TEST(server_ctx4_first_passes_copy_dropped)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_redundant_dedup);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(mqvpn_client_test_conn_peer_dedup(lb.cli), 1);
    uint64_t dr, old;
    ASSERT_EQ(ctx4_feed(&lb, 7), 1);
    ASSERT_EQ(ctx4_feed(&lb, 7), 0);
    dedup_counters(&lb, &dr, &old);
    ASSERT_EQ(dr, 1);
    ASSERT_EQ(old, 0);
    loopback_teardown(&lb);
}

TEST(server_ctx4_too_old_counted)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_redundant_dedup);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    uint64_t dr, old;
    ASSERT_EQ(ctx4_feed(&lb, 1000000), 1);
    ASSERT_EQ(ctx4_feed(&lb, 0), 0);
    dedup_counters(&lb, &dr, &old);
    ASSERT_EQ(dr, 0);
    ASSERT_EQ(old, 1);
    loopback_teardown(&lb);
}

TEST(server_ctx4_unregistered_dropped)
{
    /* the client is not redundant, so it did not advertise */
    loopback_t lb;
    loopback_setup(&lb, NULL);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    uint64_t dr, old;
    ASSERT_EQ(ctx4_feed(&lb, 0), 0);
    ASSERT_EQ(ctx4_feed(&lb, 0), 0);
    dedup_counters(&lb, &dr, &old);
    ASSERT_EQ(dr, 0);
    ASSERT_EQ(old, 0);
    loopback_teardown(&lb);
}

TEST(server_ctx4_short_dropped)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_redundant_dedup);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    uint8_t buf[MQVPN_DEDUP_HDR_LEN] = {0};
    int calls = g_tun_output_called;
    ASSERT_EQ(mqvpn_server_test_dgram_read(lb.svr, g_cli_tunnel_info.assigned_ip[3],
                                           MQVPN_CTX_DEDUP, buf, sizeof(buf)),
              0);
    ASSERT_EQ(g_tun_output_called - calls, 0);
    uint64_t dr, old;
    dedup_counters(&lb, &dr, &old);
    ASSERT_EQ(dr, 0);
    ASSERT_EQ(old, 0);
    /* a short frame did not use up the window: seq 0 still passes */
    ASSERT_EQ(ctx4_feed(&lb, 0), 1);
    loopback_teardown(&lb);
}

TEST(server_dedup_off_no_echo)
{
    loopback_t lb;
    g_lb_server_tweak = tweak_server_dedup_off;
    loopback_setup(&lb, tweak_redundant_dedup);
    g_lb_server_tweak = NULL;
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(mqvpn_client_test_conn_peer_dedup(lb.cli), 0);
    ASSERT_EQ(ctx4_feed(&lb, 0), 0);
    loopback_teardown(&lb);
}

TEST(server_client_dedup_off_no_advertise)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_redundant_no_dedup);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    ASSERT_EQ(mqvpn_client_test_conn_peer_dedup(lb.cli), 0);
    ASSERT_EQ(ctx4_feed(&lb, 0), 0);
    loopback_teardown(&lb);
}

TEST(server_new_connection_starts_empty_window)
{
    loopback_t lb;
    loopback_setup(&lb, tweak_redundant_dedup_reconnect);
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    uint64_t dr, old;
    ASSERT_EQ(ctx4_feed(&lb, 0), 1);
    ASSERT_EQ(ctx4_feed(&lb, 0), 0);
    dedup_counters(&lb, &dr, &old);
    ASSERT_EQ(dr, 1);

    ASSERT_EQ(mqvpn_client_test_kill_conn(lb.cli), 0);
    loopback_pump_until(&lb, done_client_reconnecting, 5000);
    ASSERT_EQ(mqvpn_client_connect(lb.cli), MQVPN_OK);
    loopback_pump_until(&lb, done_second_tunnel, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 2);
    ASSERT_EQ(mqvpn_client_test_conn_peer_dedup(lb.cli), 1);

    dedup_counters(&lb, &dr, &old);
    ASSERT_EQ(dr, 0);
    ASSERT_EQ(old, 0);
    ASSERT_EQ(ctx4_feed(&lb, 0), 1);
    loopback_teardown(&lb);
}

/* UDP 5000 -> 443 from outside to the client's tunnel address. */
static void
downlink_udp_pkt(uint8_t pkt[1000])
{
    uplink_pkt(pkt);
    memcpy(pkt + 16, pkt + 12, 4);
    memset(pkt + 12, 8, 4);
    pkt[20] = 0x13;
    pkt[21] = 0x88;
    pkt[22] = 0x01;
    pkt[23] = 0xbb;
    pkt[24] = 980 >> 8;
    pkt[25] = 980 & 0xff;
}

/* A send of the server's queue drain can run the connection logic (UdpGso
 * off: the send is not deferred), which ends the session when the client has
 * closed its CONNECT-IP stream. The drain must not touch the queue the
 * release freed (ASan), nor the reorder state it took before the send. */
static void
tweak_no_gso(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_set_udp_gso(cfg, 0), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_reorder_enabled(cfg, MQVPN_REORDER_ON), MQVPN_OK);
}

TEST(server_tunnel_stream_closed_while_queued)
{
    for (int round = 0; round < 8; round++) {
        loopback_t lb;
        g_lb_server_tweak = tweak_no_gso;
        loopback_setup(&lb, tweak_reorder_on);
        g_lb_server_tweak = NULL;
        loopback_pump_until(&lb, done_established, 10000);
        ASSERT_EQ(g_cli_tunnel_ready_called, 1);

        uint8_t pkt[1000];
        downlink_udp_pkt(pkt);
        ASSERT_EQ(mqvpn_client_test_close_tunnel_stream(lb.cli), 0);
        /* xquic ends the stream from a timer, 3 PTOs after its last packet.
         * Once that packet is out, let the timer come due while packets are
         * queued and xquic, after some ACKs, has room again: the next engine
         * run is then in a send of the queue's drain. */
        for (int k = 0; k < 100 && !g_client_disconnected_called; k++) {
            mqvpn_bind_posix_server_drain(lb.svr_tctx, lb.svr, 64);
            struct timespec ts = {.tv_nsec = 200000000};
            if (k >= 20) nanosleep(&ts, NULL);
            for (int n = 0; n < 600 && !g_client_disconnected_called; n++)
                mqvpn_server_on_tun_packet(lb.svr, pkt, sizeof(pkt));
            if (!g_client_disconnected_called) mqvpn_server_tick(lb.svr);
            mqvpn_bind_posix_path_drain(lb.cli_tctx, lb.cli, lb.path_h, 64);
            mqvpn_client_tick(lb.cli);
        }
        ASSERT_EQ(g_client_disconnected_called, 1);
        loopback_teardown(&lb);
    }
}

/* The server takes the reorder sequence when a packet leaves the queue: the
 * ones the full queue dropped use none, so the next one is always the number
 * of packets sent. */
TEST(server_queue_drops_leave_no_reorder_gap)
{
    loopback_t lb;
    g_lb_server_tweak = tweak_reorder_on;
    loopback_setup(&lb, tweak_reorder_on);
    g_lb_server_tweak = NULL;
    loopback_pump_until(&lb, done_established, 10000);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    uint32_t off = g_cli_tunnel_info.assigned_ip[3]; /* pool 10.0.0.0/24 */
    ASSERT_EQ(mqvpn_client_set_tun_active(lb.cli, 1, -1), MQVPN_OK);

    uint8_t pkt[1000];
    downlink_udp_pkt(pkt);
    for (int k = 0; k < 2000; k++)
        ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, pkt, sizeof(pkt)), MQVPN_OK);
    int64_t dropped = mqvpn_server_test_dgram_dropped(lb.svr, off);
    ASSERT_EQ(dropped > 0, 1);
    mqvpn_stats_t st = {.struct_size = sizeof(st)};
    ASSERT_EQ(mqvpn_server_get_stats(lb.svr, &st), MQVPN_OK);
    ASSERT_EQ((int64_t)st.dgram_sent < 2000 - dropped, 1); /* some wait */
    ASSERT_EQ(mqvpn_server_test_reorder_next_seq(lb.svr, off, pkt, sizeof(pkt)),
              (int64_t)st.dgram_sent);

    loopback_pump_until(&lb, done_never, 500); /* all sent */
    ASSERT_EQ(mqvpn_server_get_stats(lb.svr, &st), MQVPN_OK);
    ASSERT_EQ((int64_t)st.dgram_sent, 2000 - dropped);
    ASSERT_EQ(mqvpn_server_test_reorder_next_seq(lb.svr, off, pkt, sizeof(pkt)),
              (int64_t)st.dgram_sent);
    /* the stamped packets travelled on Context ID 2 and the client's engine
     * took them */
    mqvpn_reorder_stats_t rs;
    ASSERT_EQ(mqvpn_client_get_reorder_stats(lb.cli, &rs), 0);
    ASSERT_EQ(rs.delivered_count > 0, 1);
    loopback_teardown(&lb);
}

/* max_clients config boundary */

/* ── A client's status lists its live paths, however many it closed ──
 *
 * xquic keeps a closed path in the connection's path list, and so in
 * xqc_conn_get_stats()'s paths_info, until the connection ends, and a
 * network that comes back takes a new path ID. The status has room for
 * MQVPN_MAX_PATHS paths, so the paths still open come first. */

typedef struct {
    int svr_fd;
    void *svr_tctx;
    mqvpn_server_t *svr;
    mqvpn_client_t *cli;
    int cli_fd[2];
    void *cli_tctx[2];
    mqvpn_path_handle_t ph[2];
} status_churn_t;

static void
status_churn_pump(status_churn_t *f, int ms)
{
    for (int elapsed = 0; elapsed < ms;) {
        drain_and_tick2(f->svr, f->svr_tctx, f->cli, f->cli_tctx, f->ph);
        struct pollfd pfds[3] = {
            {.fd = f->svr_fd, .events = POLLIN},
            {.fd = f->cli_fd[0], .events = POLLIN},
            {.fd = f->cli_fd[1], .events = POLLIN},
        };
        int w = poll(pfds, 3, 10);
        elapsed += (w == 0) ? 10 : 1;
    }
}

static int
status_churn_pump_until_active(status_churn_t *f, int want, int max_ms)
{
    for (int elapsed = 0; elapsed < max_ms; elapsed += 20) {
        status_churn_pump(f, 20);
        if (count_active_paths(f->cli) == want) return 1;
    }
    return 0;
}

static void
status_churn_open_path(status_churn_t *f, int k)
{
    f->cli_fd[k] = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    ASSERT_NE(f->cli_fd[k], -1);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(f->cli_fd[k], (struct sockaddr *)&a, sizeof(a)), 0);
    socklen_t alen = sizeof(a);
    getsockname(f->cli_fd[k], (struct sockaddr *)&a, &alen);
    mqvpn_path_desc_t desc;
    memset(&desc, 0, sizeof(desc));
    desc.struct_size = sizeof(desc);
    memcpy(desc.local_addr, &a, sizeof(a));
    desc.local_addr_len = sizeof(a);
    mqvpn_bind_posix_opts_t bopts = {0};
    bopts.struct_size = sizeof(bopts);
    bopts.socket_buf_bytes = -1;
    void *tctx = NULL;
    ASSERT_EQ(mqvpn_bind_posix_path_new(f->cli_fd[k], &bopts, &tctx), MQVPN_OK);
    /* A removed slot is reused once xquic has closed its path too. */
    f->ph[k] = (mqvpn_path_handle_t)-1;
    for (int elapsed = 0; elapsed < 5000; elapsed += 10) {
        f->ph[k] =
            mqvpn_client_add_path(f->cli, &desc, mqvpn_bind_posix_path_ops(), tctx, NULL);
        if (f->ph[k] != (mqvpn_path_handle_t)-1) break;
        status_churn_pump(f, 10);
    }
    ASSERT_NE(f->ph[k], (mqvpn_path_handle_t)-1);
    f->cli_tctx[k] = tctx;
}

TEST(server_status_lists_live_paths_after_path_churn)
{
    status_churn_t f;
    reset_mocks();
    g_cli_tunnel_ready_called = 0;
    memset(&f, 0, sizeof(f));
    f.cli_fd[0] = f.cli_fd[1] = -1;

    f.svr_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    ASSERT_NE(f.svr_fd, -1);
    struct sockaddr_in svr_addr;
    memset(&svr_addr, 0, sizeof(svr_addr));
    svr_addr.sin_family = AF_INET;
    svr_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(bind(f.svr_fd, (struct sockaddr *)&svr_addr, sizeof(svr_addr)), 0);
    socklen_t alen = sizeof(svr_addr);
    getsockname(f.svr_fd, (struct sockaddr *)&svr_addr, &alen);

    /* 16 path IDs up front on both ends, so no re-creation below waits for
     * a MAX_PATH_ID grant. */
    mqvpn_config_t *svr_cfg = make_server_config();
    mqvpn_config_set_multipath(svr_cfg, 1);
    ASSERT_EQ(mqvpn_config_set_init_max_path_id(svr_cfg, 16), MQVPN_OK);
    mqvpn_server_callbacks_t svr_cbs = MQVPN_SERVER_CALLBACKS_INIT;
    svr_cbs.tun_output = mock_tun_output;
    svr_cbs.tunnel_config_ready = mock_tunnel_config_ready;
    f.svr = mqvpn_server_new(svr_cfg, &svr_cbs, NULL);
    ASSERT_NOT_NULL(f.svr);
    mqvpn_config_free(svr_cfg);
    mqvpn_bind_posix_opts_t svr_bopts = {0};
    svr_bopts.struct_size = sizeof(svr_bopts);
    svr_bopts.socket_buf_bytes = -1;
    ASSERT_EQ(mqvpn_bind_posix_server_new(f.svr_fd, &svr_bopts, &f.svr_tctx), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_set_transport(f.svr, mqvpn_bind_posix_server_ops(), f.svr_tctx,
                                         (struct sockaddr *)&svr_addr, sizeof(svr_addr)),
              MQVPN_OK);
    ASSERT_EQ(mqvpn_server_start(f.svr), MQVPN_OK);

    mqvpn_config_t *cli_cfg = mqvpn_config_new();
    mqvpn_config_set_server(cli_cfg, "127.0.0.1", ntohs(svr_addr.sin_port));
    mqvpn_config_set_insecure(cli_cfg, 1);
    mqvpn_config_set_multipath(cli_cfg, 1);
    ASSERT_EQ(mqvpn_config_set_init_max_path_id(cli_cfg, 16), MQVPN_OK);
    mqvpn_config_set_log_level(cli_cfg, MQVPN_LOG_ERROR);
    mqvpn_client_callbacks_t cli_cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cli_cbs.tun_output = mock_cli_tun_output;
    cli_cbs.tunnel_config_ready = mock_cli_tunnel_ready;
    f.cli = mqvpn_client_new(cli_cfg, &cli_cbs, NULL);
    ASSERT_NOT_NULL(f.cli);
    mqvpn_config_free(cli_cfg);

    status_churn_open_path(&f, 0);
    status_churn_open_path(&f, 1);
    mqvpn_client_set_server_addr(f.cli, (struct sockaddr *)&svr_addr, sizeof(svr_addr));
    ASSERT_EQ(mqvpn_client_connect(f.cli), MQVPN_OK);
    for (int elapsed = 0; elapsed < 15000 && g_cli_tunnel_ready_called == 0;
         elapsed += 20)
        status_churn_pump(&f, 20);
    ASSERT_EQ(g_cli_tunnel_ready_called, 1);
    mqvpn_client_set_tun_active(f.cli, 1, -1);
    ASSERT_EQ(status_churn_pump_until_active(&f, 2, 15000), 1);

    /* Eight times, the second path's network goes away and comes back. */
    for (int cycle = 0; cycle < 8; cycle++) {
        ASSERT_EQ(mqvpn_client_remove_path(f.cli, f.ph[1]), MQVPN_OK);
        close(f.cli_fd[1]);
        ASSERT_EQ(mqvpn_client_on_platform_path_released(f.cli, f.ph[1]), MQVPN_OK);
        f.cli_tctx[1] = NULL;
        f.cli_fd[1] = -1;
        status_churn_open_path(&f, 1);
        ASSERT_EQ(status_churn_pump_until_active(&f, 2, 5000), 1);
    }

    /* Both live paths are in the server's status of this client, ACTIVE. */
    int active = 0;
    for (int elapsed = 0; elapsed < 5000 && active != 2; elapsed += 100) {
        status_churn_pump(&f, 100);
        mqvpn_client_info_t ci[2];
        int n = 0;
        ASSERT_EQ(mqvpn_server_get_client_info(f.svr, ci, 2, &n), MQVPN_OK);
        ASSERT_EQ(n, 1);
        ASSERT_EQ(ci[0].n_paths <= MQVPN_MAX_PATHS, 1);
        active = 0;
        for (int p = 0; p < ci[0].n_paths; p++)
            if (ci[0].paths[p].state == MQVPN_XQC_PATH_STATE_ACTIVE) active++;
    }
    ASSERT_EQ(active, 2);

    mqvpn_client_destroy(f.cli);
    mqvpn_server_destroy(f.svr);
    close(f.svr_fd);
    for (int k = 0; k < 2; k++)
        if (f.cli_fd[k] >= 0) close(f.cli_fd[k]);
}

TEST(server_max_clients_config)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_listen(cfg, "0.0.0.0", 4433);
    mqvpn_config_set_max_clients(cfg, 1);
    ASSERT_EQ(cfg->max_clients, 1);

    /* Out of range is refused and the value is kept */
    ASSERT_EQ(mqvpn_config_set_max_clients(cfg, 0), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->max_clients, 1);

    mqvpn_config_free(cfg);
}

/* ── Fixed per-user tunnel addresses ── */

static void
srv_alice50_bob(mqvpn_config_t *cfg)
{
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "alice", "ka", "10.0.0.50"), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_add_user(cfg, "bob", "kb"), MQVPN_OK);
}

static void
srv_alice50_bob_max1(mqvpn_config_t *cfg)
{
    srv_alice50_bob(cfg);
    mqvpn_config_set_max_clients(cfg, 1);
}

static void
cli_key_ka(mqvpn_config_t *cfg)
{
    mqvpn_config_set_auth_key(cfg, "ka");
    mqvpn_config_set_reconnect(cfg, 0, 0); /* an evicted client must stay gone */
}

static void
cli_key_kb(mqvpn_config_t *cfg)
{
    mqvpn_config_set_auth_key(cfg, "kb");
    mqvpn_config_set_reconnect(cfg, 0, 0);
}

/* A further client of the loopback server: own socket and key. */
typedef struct {
    int fd;
    void *tctx;
    mqvpn_client_t *cli;
    mqvpn_path_handle_t path_h;
    int ready;
    int tun_out;
    mqvpn_tunnel_info_t info;
} fx_cli_t;

static void
fx_cli_tun_output(const uint8_t *pkt, size_t len, void *user_ctx)
{
    (void)pkt;
    (void)len;
    ((fx_cli_t *)user_ctx)->tun_out++;
}

static void
fx_cli_ready(const mqvpn_tunnel_info_t *info, void *user_ctx)
{
    fx_cli_t *c = user_ctx;
    c->ready = 1;
    c->info = *info;
}

static void
fx_cli_start(loopback_t *lb, fx_cli_t *c, const char *key)
{
    memset(c, 0, sizeof(*c));
    c->fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    ASSERT_NE(c->fd, -1);
    struct sockaddr_in a = {.sin_family = AF_INET,
                            .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    ASSERT_EQ(bind(c->fd, (struct sockaddr *)&a, sizeof(a)), 0);
    socklen_t alen = sizeof(a);
    getsockname(c->fd, (struct sockaddr *)&a, &alen);

    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "127.0.0.1", ntohs(lb->svr_addr.sin_port));
    mqvpn_config_set_insecure(cfg, 1);
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_ERROR);
    mqvpn_config_set_auth_key(cfg, key);
    mqvpn_config_set_reconnect(cfg, 0, 0);
    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = fx_cli_tun_output;
    cbs.tunnel_config_ready = fx_cli_ready;
    c->cli = mqvpn_client_new(cfg, &cbs, c);
    ASSERT_NOT_NULL(c->cli);
    mqvpn_config_free(cfg);

    mqvpn_path_desc_t desc;
    memset(&desc, 0, sizeof(desc));
    desc.struct_size = sizeof(desc);
    memcpy(desc.local_addr, &a, sizeof(a));
    desc.local_addr_len = sizeof(a);
    mqvpn_bind_posix_opts_t bo = {0};
    bo.struct_size = sizeof(bo);
    bo.udp_gso = 1;
    bo.socket_buf_bytes = -1;
    ASSERT_EQ(mqvpn_bind_posix_path_new(c->fd, &bo, &c->tctx), MQVPN_OK);
    c->path_h =
        mqvpn_client_add_path(c->cli, &desc, mqvpn_bind_posix_path_ops(), c->tctx, NULL);
    ASSERT_NE(c->path_h, (mqvpn_path_handle_t)-1);
    mqvpn_client_set_server_addr(c->cli, (struct sockaddr *)&lb->svr_addr,
                                 sizeof(lb->svr_addr));
    ASSERT_EQ(mqvpn_client_connect(c->cli), MQVPN_OK);
}

static void
fx_cli_stop(fx_cli_t *c)
{
    mqvpn_client_destroy(c->cli);
    close(c->fd);
}

/* The fixture's own client viewed as a pump participant (counters stay global). */
static fx_cli_t
fx_lb_view(const loopback_t *lb)
{
    fx_cli_t v = {
        .fd = lb->cli_fd, .tctx = lb->cli_tctx, .cli = lb->cli, .path_h = lb->path_h};
    return v;
}

/* Drive the server and the chosen clients until done(arg) or max_ms (wall clock);
 * done == NULL runs the whole budget. Unlisted clients are left unpumped. */
static void
fx_pump(loopback_t *lb, fx_cli_t **cl, int n, int (*done)(void *), void *arg, int max_ms)
{
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        mqvpn_bind_posix_server_drain(lb->svr_tctx, lb->svr, 64);
        for (int i = 0; i < n; i++)
            mqvpn_bind_posix_path_drain(cl[i]->tctx, cl[i]->cli, cl[i]->path_h, 64);
        mqvpn_server_tick(lb->svr);
        for (int i = 0; i < n; i++)
            mqvpn_client_tick(cl[i]->cli);
        if (done && done(arg)) return;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        if ((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 >=
            max_ms)
            return;
        struct pollfd pf[1 + 8];
        pf[0] = (struct pollfd){.fd = lb->svr_fd, .events = POLLIN};
        for (int i = 0; i < n; i++)
            pf[1 + i] = (struct pollfd){.fd = cl[i]->fd, .events = POLLIN};
        poll(pf, 1 + n, 5);
    }
}

typedef struct {
    char kind;
    int n;
} ev_want_t;

static int
done_ev(void *arg)
{
    const ev_want_t *w = arg;
    return ev_count(w->kind) >= w->n;
}

static int
done_ready(void *arg)
{
    return ((fx_cli_t *)arg)->ready;
}

/* Start `c`, pump it (plus `others`) until its tunnel is up, then activate it. */
static void
fx_connect(loopback_t *lb, fx_cli_t *c, const char *key, fx_cli_t **others, int n_others)
{
    fx_cli_start(lb, c, key);
    fx_cli_t *cl[8];
    int n = 0;
    cl[n++] = c;
    for (int i = 0; i < n_others; i++)
        cl[n++] = others[i];
    fx_pump(lb, cl, n, done_ready, c, 10000);
    ASSERT_EQ(c->ready, 1);
    ASSERT_EQ(mqvpn_client_set_tun_active(c->cli, 1, -1), MQVPN_OK);
}

static void
fx_inner_pkt(uint8_t pkt[40], const uint8_t src[4], const uint8_t dst[4])
{
    memset(pkt, 0, 40);
    pkt[0] = 0x45;
    pkt[3] = 40;
    pkt[8] = 64;
    pkt[9] = 17;
    memcpy(pkt + 12, src, 4);
    memcpy(pkt + 16, dst, 4);
}

static void
lb_connect(loopback_t *lb, void (*svr_tweak)(mqvpn_config_t *),
           void (*cli_tweak)(mqvpn_config_t *))
{
    g_lb_server_tweak = svr_tweak;
    loopback_setup(lb, cli_tweak);
    g_lb_server_tweak = NULL;
    loopback_pump_until(lb, done_established, 10000);
    ASSERT_EQ(g_client_connected_called, 1);
    ASSERT_EQ(mqvpn_client_set_tun_active(lb->cli, 1, -1), MQVPN_OK);
}

static mqvpn_server_t *
fx_plain_server(void (*tweak)(mqvpn_config_t *))
{
    mqvpn_config_t *cfg = make_server_config();
    if (tweak) tweak(cfg);
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = mock_tun_output;
    cbs.tunnel_config_ready = mock_tunnel_config_ready;
    mqvpn_server_t *s = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    return s;
}

static void
srv_alice_outside(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "alice", "ka", "10.0.1.5"), MQVPN_OK);
}

static void
srv_alice_server_addr(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "alice", "ka", "10.0.0.1"), MQVPN_OK);
}

static void
srv_alice_broadcast(mqvpn_config_t *cfg)
{
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "alice", "ka", "255.255.255.255"), MQVPN_OK);
}

TEST(server_new_rejects_fixed_ip_outside_pool)
{
    ASSERT_NULL(fx_plain_server(srv_alice_outside));
    ASSERT_NULL(fx_plain_server(srv_alice_server_addr));
    ASSERT_NULL(fx_plain_server(srv_alice_broadcast));
}

TEST(fixed_ip_assigned)
{
    loopback_t lb;
    lb_connect(&lb, srv_alice50_bob, cli_key_ka);
    ASSERT_EQ(g_cli_tunnel_info.assigned_ip[3], 50);
    ASSERT_EQ(g_ev_n, 1);
    ASSERT_EQ(g_ev[0].kind, 'C');
    ASSERT_EQ(g_ev[0].id, 50);
    loopback_teardown(&lb);
}

static void
run_takeover(void (*svr_tweak)(mqvpn_config_t *))
{
    loopback_t lb;
    lb_connect(&lb, svr_tweak, cli_key_ka);
    ASSERT_EQ(g_cli_tunnel_info.assigned_ip[3], 50);
    fx_cli_t old1 = fx_lb_view(&lb);

    /* alice #2 connects while alice #1 is not pumped. */
    fx_cli_t a2;
    fx_connect(&lb, &a2, "ka", NULL, 0);
    ASSERT_EQ(a2.info.assigned_ip[3], 50);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 1);

    /* The evicted connection sends one packet before anything else happens. */
    int tun0 = g_tun_output_called;
    uint8_t pkt[40];
    fx_inner_pkt(pkt, g_cli_tunnel_info.assigned_ip, (const uint8_t[]){8, 8, 8, 8});
    ASSERT_EQ(mqvpn_client_on_tun_packet(lb.cli, pkt, sizeof(pkt)), MQVPN_OK);
    fx_cli_t *all[] = {&old1, &a2};
    ev_want_t x1 = {'X', 1};
    fx_pump(&lb, all, 2, done_ev, &x1, 5000);
    ASSERT_EQ(ev_count('X'), 1);
    ASSERT_EQ(g_tun_output_called, tun0);

    /* C50, D50, C50, X: one disconnect, teardown after the replacement. */
    ASSERT_EQ(g_ev_n, 4);
    const char want[] = "CDCX";
    for (int i = 0; i < 4; i++)
        ASSERT_EQ(g_ev[i].kind, want[i]);
    ASSERT_EQ(g_ev[1].id, 50);
    ASSERT_EQ(g_ev[2].id, 50);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 1);
    ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, 50), 1);

    /* alice #2 owns the address in both directions. */
    fx_inner_pkt(pkt, a2.info.assigned_ip, (const uint8_t[]){8, 8, 8, 8});
    ASSERT_EQ(mqvpn_client_on_tun_packet(a2.cli, pkt, sizeof(pkt)), MQVPN_OK);
    fx_cli_t *only2[] = {&a2};
    for (int i = 0; i < 400 && g_tun_output_called == tun0; i++)
        fx_pump(&lb, only2, 1, NULL, NULL, 5);
    ASSERT_EQ(g_tun_output_called, tun0 + 1);

    fx_inner_pkt(pkt, (const uint8_t[]){8, 8, 8, 8}, a2.info.assigned_ip);
    ASSERT_EQ(mqvpn_server_on_tun_packet(lb.svr, pkt, sizeof(pkt)), MQVPN_OK);
    for (int i = 0; i < 400 && a2.tun_out == 0; i++)
        fx_pump(&lb, only2, 1, NULL, NULL, 5);
    ASSERT_EQ(a2.tun_out, 1);

    fx_cli_stop(&a2);
    loopback_teardown(&lb);
}

TEST(fixed_ip_takeover)
{
    run_takeover(srv_alice50_bob);
}

TEST(fixed_ip_full_server_still_takes_over)
{
    run_takeover(srv_alice50_bob_max1);
}

TEST(fixed_ip_key_update_keeps_reservation)
{
    loopback_t lb;
    lb_connect(&lb, srv_alice50_bob, cli_key_ka);
    ASSERT_EQ(mqvpn_server_add_user_ip(lb.svr, "alice", "ka2", NULL), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 1);
    fx_cli_t v = fx_lb_view(&lb);
    fx_cli_t *cl[] = {&v};
    fx_pump(&lb, cl, 1, NULL, NULL, 300);
    ASSERT_EQ(g_client_disconnected_called, 0);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 1);
    ASSERT_EQ(mqvpn_server_add_user_ip(lb.svr, "x", "kx", "10.0.0.50"),
              MQVPN_ERR_INVALID_ARG);
    loopback_teardown(&lb);
}

/* Removing the last credential must not open the server: with no global key
 * and no user left, every client is refused until a user is added again. */
TEST(remove_last_user_keeps_auth_required)
{
    loopback_t lb;
    lb_connect(&lb, srv_alice50_bob, cli_key_ka);
    ASSERT_EQ(mqvpn_server_remove_user(lb.svr, "alice"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_remove_user(lb.svr, "bob"), MQVPN_OK);

    fx_cli_t v = fx_lb_view(&lb);
    fx_cli_t stranger;
    fx_cli_start(&lb, &stranger, "ka");
    fx_cli_t *cl[] = {&stranger, &v};
    fx_pump(&lb, cl, 2, done_ready, &stranger, 1500);
    ASSERT_EQ(stranger.ready, 0);
    /* The removed user's connection closes asynchronously: wait for it. */
    ev_want_t gone = {'D', 1};
    fx_pump(&lb, cl, 2, done_ev, &gone, 10000);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 0);

    ASSERT_EQ(mqvpn_server_add_user(lb.svr, "carol", "kc"), MQVPN_OK);
    fx_cli_t carol;
    fx_cli_t *others[] = {&stranger, &v};
    fx_connect(&lb, &carol, "kc", others, 2);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 1);

    fx_cli_stop(&carol);
    fx_cli_stop(&stranger);
    loopback_teardown(&lb);
}

TEST(runtime_reserve_evicts_occupant)
{
    loopback_t lb;
    lb_connect(&lb, srv_alice50_bob, cli_key_kb);
    ASSERT_EQ(g_cli_tunnel_info.assigned_ip[3], 2);
    ASSERT_EQ(mqvpn_server_add_user_ip(lb.svr, "carol", "kc", "10.0.0.2"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 0);
    ASSERT_EQ(g_ev[g_ev_n - 1].kind, 'D');
    ASSERT_EQ(g_ev[g_ev_n - 1].id, 2);
    ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, 2), 0);

    fx_cli_t v = fx_lb_view(&lb);
    fx_cli_t *cl[] = {&v};
    ev_want_t x1 = {'X', 1};
    fx_pump(&lb, cl, 1, done_ev, &x1, 5000);
    ASSERT_EQ(ev_count('X'), 1);
    ASSERT_EQ(ev_count('D'), 1);
    ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, 2), 0);
    loopback_teardown(&lb);
}

TEST(runtime_reserve_change_two_sessions)
{
    loopback_t lb;
    lb_connect(&lb, srv_alice50_bob, cli_key_ka);
    fx_cli_t old_alice = fx_lb_view(&lb);
    fx_cli_t old_bob;
    fx_connect(&lb, &old_bob, "kb", NULL, 0);
    ASSERT_EQ(old_bob.info.assigned_ip[3], 2);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 2);

    ASSERT_EQ(mqvpn_server_add_user_ip(lb.svr, "alice", "ka", "10.0.0.2"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 0);
    ASSERT_EQ(ev_count('D'), 2);
    ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, 2), 0);
    ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, 50), 0);

    fx_cli_t new_alice, new_bob;
    fx_cli_t *fresh[] = {&new_alice, &new_bob};
    fx_cli_start(&lb, &new_alice, "ka");
    fx_cli_start(&lb, &new_bob, "kb");
    fx_pump(&lb, fresh, 2, done_ready, &new_alice, 10000);
    fx_pump(&lb, fresh, 2, done_ready, &new_bob, 10000);
    ASSERT_EQ(new_alice.ready, 1);
    ASSERT_EQ(new_bob.ready, 1);
    ASSERT_EQ(mqvpn_client_set_tun_active(new_alice.cli, 1, -1), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_set_tun_active(new_bob.cli, 1, -1), MQVPN_OK);
    ASSERT_EQ(new_alice.info.assigned_ip[3], 2);
    ASSERT_NE(new_bob.info.assigned_ip[3], 2);
    ASSERT_EQ(ev_count('C'), 4);

    fx_cli_t *all[] = {&old_alice, &old_bob, &new_alice, &new_bob};
    ev_want_t x2 = {'X', 2};
    fx_pump(&lb, all, 4, done_ev, &x2, 8000);
    ASSERT_EQ(ev_count('X'), 2);
    /* The old sessions' teardown runs on xquic's real-time close timer, so it
     * may land before or after the replacements: either way no D follows. */
    ASSERT_EQ(ev_count('D'), 2);
    ASSERT_EQ(g_ev_n, 8);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 2);
    ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, 2), 1);
    ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, new_bob.info.assigned_ip[3]), 1);

    fx_cli_stop(&old_bob);
    fx_cli_stop(&new_alice);
    fx_cli_stop(&new_bob);
    loopback_teardown(&lb);
}

TEST(remove_then_reassign_while_old_conn_lingers)
{
    loopback_t lb;
    lb_connect(&lb, srv_alice50_bob, cli_key_ka);
    fx_cli_t v = fx_lb_view(&lb);
    ASSERT_EQ(mqvpn_server_remove_user(lb.svr, "alice"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_add_user_ip(lb.svr, "carol", "kc", "10.0.0.50"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 0);
    ASSERT_EQ(g_ev[g_ev_n - 1].kind, 'D');
    ASSERT_EQ(g_ev[g_ev_n - 1].id, 50);

    fx_cli_t carol;
    fx_connect(&lb, &carol, "kc", NULL, 0);
    ASSERT_EQ(carol.info.assigned_ip[3], 50);
    fx_cli_t *cl[] = {&v, &carol};
    ev_want_t x1 = {'X', 1};
    fx_pump(&lb, cl, 2, done_ev, &x1, 5000);
    ASSERT_EQ(ev_count('X'), 1);
    ASSERT_EQ(g_ev[g_ev_n - 2].kind, 'C');
    ASSERT_EQ(g_ev[g_ev_n - 1].kind, 'X');
    ASSERT_EQ(mqvpn_server_get_n_clients(lb.svr), 1);
    ASSERT_EQ(mqvpn_server_test_pool_used(lb.svr, 50), 1);

    fx_cli_stop(&carol);
    loopback_teardown(&lb);
}

TEST(add_user_ip_rejects_without_side_effects)
{
    mqvpn_server_t *s = fx_plain_server(srv_alice50_bob);
    ASSERT_NOT_NULL(s);
    char names[8][64];
    int n = mqvpn_server_list_users(s, names, 8);
    char long_name[65];
    memset(long_name, 'n', 64);
    long_name[64] = '\0';
    ASSERT_EQ(mqvpn_server_add_user_ip(s, "y", "ky", "10.0.1.5"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_server_add_user_ip(s, "y", "ky", "10.0.0.1"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_server_add_user_ip(s, "y", "ky", "0.0.0.0"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_server_add_user_ip(s, "y", "ky", "bad"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_server_add_user_ip(s, long_name, "ky", "10.0.0.60"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_server_list_users(s, names, 8), n);
    ASSERT_EQ(mqvpn_server_add_user_ip(s, "y", "ky", "10.0.0.50"), MQVPN_ERR_INVALID_ARG);
    mqvpn_server_destroy(s);
}

TEST(remove_user_frees_reservation)
{
    mqvpn_server_t *s = fx_plain_server(srv_alice50_bob);
    ASSERT_NOT_NULL(s);
    ASSERT_EQ(mqvpn_server_remove_user(s, "alice"), MQVPN_OK);
    ASSERT_EQ(mqvpn_server_add_user_ip(s, "y", "ky", "10.0.0.50"), MQVPN_OK);
    mqvpn_server_destroy(s);
}

TEST(sched_refusal_reason)
{
    ASSERT_EQ(strcmp(mqvpn_server_test_sched_refusal_reason(-XQC_ESTATE), "paths"), 0);
    ASSERT_EQ(strcmp(mqvpn_server_test_sched_refusal_reason(-XQC_EMALLOC), "engine"), 0);
}

/* Main */

int
main(void)
{
    printf("test_server: libmqvpn server API tests\n");

    /* server_new validation */
    run_server_new_null_config();
    run_server_new_null_callbacks();
    run_server_new_bad_abi();
    run_server_new_missing_tun_output();
    run_server_new_missing_tunnel_config_ready();
    run_server_new_destroy();
    run_server_destroy_null();
    run_server_user_name_length();
    run_server_logs_bbr2_flags();
    run_server_egress_fd_budget();
    run_sched_refusal_reason();

    /* Lifecycle */
    run_server_lifecycle();
    run_server_lifecycle_with_tun_mtu();
    run_server_lifecycle_with_path_mtu();
    run_server_path_mtu_warning();
    run_server_lifecycle_path_mtu_v6_minimum();
    run_server_lifecycle_with_v6();
    run_server_double_start();

    /* set_transport */
    run_server_set_transport_args();
    run_server_get_stats_failure_reports_zero();
    run_server_start_without_transport_is_legal();

    /* Null safety */
    run_server_get_stats_null();
    run_server_get_interest_null();
    run_server_tick_null();
    run_server_on_tun_packet_null();
    run_server_on_socket_recv_null();

    /* reorder stats getter (aggregate; empty-sum contract) */
    run_server_get_reorder_stats_null();
    run_server_get_reorder_stats_no_conns();

    /* TUN packet with no sessions */
    run_server_on_tun_packet_no_sessions();

    /* Session lifecycle (test_server_session per impl_plan) */
    run_server_session_callbacks_registered();
    run_server_set_transport_once();
    run_server_session_on_tun_v6_no_sessions();

    /* QUIC loopback integration test (test_server_session per impl_plan) */
    run_server_session_quic_loopback();
    run_server_client_icmp_pool_broadcast_and_rate_limit();
    run_server_icmp_bucket_per_kind();
    run_server_client_info_bytes_tx_is_sent_bytes();
    run_server_path_mtu_negotiated();
    run_client_path_mtu_v6_minimum();
    run_server_reorder_mtu_only_when_negotiated();
    run_server_get_interest_wakes_for_reorder_gap_deadline();
    run_client_get_interest_wakes_for_reorder_gap_deadline();
    run_client_verifier_accepts_presented_chain();
    run_client_verifier_is_the_hostname_judge();
    run_client_verifier_reject_signals_tls_once();
    run_client_secure_without_verifier_rejects_self_signed_as_tls();
    run_client_secure_without_verifier_rejects_hostname_mismatch_as_tls();
    run_client_secure_without_verifier_rejects_expired_as_tls();
    run_client_tls_rejection_does_not_reconnect();
    run_client_unreachable_server_reports_closed();
    run_client_secure_without_verifier_uses_default_root_paths();
    run_client_verifier_receives_chain_leaf_first();
    run_client_secure_without_verifier_rejects_unknown_issuer_as_tls();
    run_server_reconnect_manual_connect();
    run_server_reconnect_manual_failure_rearm();
    run_client_conn_lost_in_tunnel_ready_reconnects();
    run_client_reconnect_clears_backpressure();
    run_client_reconnect_drops_dgram_queue();
    run_server_dgram_queue_drops_counted();
    run_server_ctx2_registered_delivered();
    run_server_ctx2_unregistered_dropped();
    run_server_ctx0_non_ip_dropped();
    run_server_ctx2_short_dropped();
    run_server_ctx4_first_passes_copy_dropped();
    run_server_ctx4_too_old_counted();
    run_server_ctx4_unregistered_dropped();
    run_server_ctx4_short_dropped();
    run_server_dedup_off_no_echo();
    run_server_client_dedup_off_no_advertise();
    run_server_new_connection_starts_empty_window();
    run_server_tunnel_stream_closed_while_queued();
    run_server_queue_drops_leave_no_reorder_gap();

    run_server_status_lists_live_paths_after_path_churn();

    run_server_new_rejects_fixed_ip_outside_pool();
    run_fixed_ip_assigned();
    run_fixed_ip_takeover();
    run_fixed_ip_full_server_still_takes_over();
    run_fixed_ip_key_update_keeps_reservation();
    run_remove_last_user_keeps_auth_required();
    run_runtime_reserve_evicts_occupant();
    run_runtime_reserve_change_two_sessions();
    run_remove_then_reassign_while_old_conn_lingers();
    run_add_user_ip_rejects_without_side_effects();
    run_remove_user_frees_reservation();

    /* max_clients config boundary */
    run_server_max_clients_config();

    printf("\n  %d/%d tests passed\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
