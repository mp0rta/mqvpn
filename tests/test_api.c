// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_api.c — libmqvpn public API lifecycle tests
 *
 * Tests: config builder, client create/destroy, error codes, callbacks ABI.
 * Does NOT require xquic or network — all engine creation is mocked or skipped.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include "fake_transport.h"
#include "libmqvpn.h"
#include "icmp.h"
#include "mqvpn_internal.h"
#include "dgram_ctx.h"
#include "dgram_frame.h"
#include "reorder_gate.h"

/* ── Test infrastructure ── */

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

#define ASSERT_STR_EQ(a, b)                                                              \
    do {                                                                                 \
        if (strcmp((a), (b)) != 0) {                                                     \
            printf("FAIL\n    %s:%d: \"%s\" != \"%s\"\n", __FILE__, __LINE__, (a), (b)); \
            exit(1);                                                                     \
        }                                                                                \
    } while (0)

/* ── Config tests ── */

/* RFC 9484 §4.7.1: what the client accepts as an ADDRESS_ASSIGN payload.
 * Each Assigned Address is request id, IP version, address, prefix length. */
TEST(address_assign_validate)
{
    static const uint8_t v4_host[] = {0, 4, 10, 0, 0, 2, 32};
    static const uint8_t v4_net[] = {0, 4, 10, 0, 0, 0, 24};
    static const uint8_t v4_any[] = {0, 4, 0, 0, 0, 0, 0};
    static const uint8_t v6_host[] = {0, 6, 0xfd, 0, 0, 0, 0, 0, 0,  0,
                                      0, 0, 0,    0, 0, 0, 0, 2, 128};
    static const uint8_t both[] = {0, 4, 10, 0, 0, 2, 32, 0, 6, 0xfd, 0, 0, 0,
                                   0, 0, 0,  0, 0, 0, 0,  0, 0, 0,    0, 2, 128};
    ASSERT_EQ(mqvpn_address_assign_validate(v4_host, sizeof(v4_host)), 0);
    ASSERT_EQ(mqvpn_address_assign_validate(v4_net, sizeof(v4_net)), 0);
    ASSERT_EQ(mqvpn_address_assign_validate(v4_any, sizeof(v4_any)), 0);
    ASSERT_EQ(mqvpn_address_assign_validate(v6_host, sizeof(v6_host)), 0);
    ASSERT_EQ(mqvpn_address_assign_validate(both, sizeof(both)), 0);
    ASSERT_EQ(mqvpn_address_assign_validate(both, 0), 0); /* no address */

    /* prefix longer than the address */
    static const uint8_t v4_33[] = {0, 4, 10, 0, 0, 2, 33};
    static const uint8_t v4_255[] = {0, 4, 0, 0, 0, 0, 255};
    static const uint8_t v6_129[] = {0, 6, 0xfd, 0, 0, 0, 0, 0, 0,  0,
                                     0, 0, 0,    0, 0, 0, 0, 0, 129};
    ASSERT_EQ(mqvpn_address_assign_validate(v4_33, sizeof(v4_33)), -1);
    ASSERT_EQ(mqvpn_address_assign_validate(v4_255, sizeof(v4_255)), -1);
    ASSERT_EQ(mqvpn_address_assign_validate(v6_129, sizeof(v6_129)), -1);

    /* address bits set beyond the prefix */
    static const uint8_t v4_host_bits[] = {0, 4, 10, 0, 0, 2, 24};
    static const uint8_t v4_bit_31[] = {0, 4, 10, 0, 0, 1, 31};
    static const uint8_t v6_host_bits[] = {0, 6, 0xfd, 0, 0, 0, 0, 0, 0,  0,
                                           0, 0, 0,    0, 0, 0, 0, 2, 112};
    ASSERT_EQ(mqvpn_address_assign_validate(v4_host_bits, sizeof(v4_host_bits)), -1);
    ASSERT_EQ(mqvpn_address_assign_validate(v4_bit_31, sizeof(v4_bit_31)), -1);
    ASSERT_EQ(mqvpn_address_assign_validate(v6_host_bits, sizeof(v6_host_bits)), -1);

    /* does not parse: unknown IP version, truncated, a bad second address */
    static const uint8_t ver5[] = {0, 5, 10, 0, 0, 2, 32};
    static const uint8_t second_bad[] = {0, 4, 10, 0, 0, 2, 32, 0, 4, 10, 0, 0, 3, 40};
    ASSERT_EQ(mqvpn_address_assign_validate(ver5, sizeof(ver5)), -1);
    ASSERT_EQ(mqvpn_address_assign_validate(v4_host, sizeof(v4_host) - 1), -1);
    ASSERT_EQ(mqvpn_address_assign_validate(v6_host, sizeof(v6_host) - 1), -1);
    ASSERT_EQ(mqvpn_address_assign_validate(second_bad, sizeof(second_bad)), -1);
}

TEST(config_new_free)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_NOT_NULL(cfg);
    mqvpn_config_free(cfg);
}

TEST(config_free_null)
{
    /* Must not crash */
    mqvpn_config_free(NULL);
}

TEST(config_set_server)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_server(cfg, "1.2.3.4", 443), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_server(NULL, "1.2.3.4", 443), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_server(cfg, NULL, 443), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_set_auth_key)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_auth_key(cfg, "testkey123"), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_auth_key(NULL, "key"), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_add_remove_user)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_add_user(cfg, "alice", "alice-key"), MQVPN_OK);
    ASSERT_EQ(cfg->n_users, 1);
    ASSERT_STR_EQ(cfg->user_names[0], "alice");
    ASSERT_STR_EQ(cfg->user_keys[0], "alice-key");

    ASSERT_EQ(mqvpn_config_add_user(cfg, "bob", "bob-key"), MQVPN_OK);
    ASSERT_EQ(cfg->n_users, 2);
    /* update existing */
    ASSERT_EQ(mqvpn_config_add_user(cfg, "alice", "alice-key-2"), MQVPN_OK);
    ASSERT_EQ(cfg->n_users, 2);
    ASSERT_STR_EQ(cfg->user_keys[0], "alice-key-2");
    ASSERT_EQ(mqvpn_config_remove_user(cfg, "bob"), MQVPN_OK);
    ASSERT_EQ(cfg->n_users, 1);
    ASSERT_STR_EQ(cfg->user_names[0], "alice");
    ASSERT_EQ(mqvpn_config_remove_user(cfg, "missing"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_add_user(NULL, "alice", "k"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_add_user(cfg, "", "k"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_remove_user(NULL, "alice"), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_add_user_ip_accepts)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "alice", "ka", "10.0.0.10"), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "alice", "ka", "10.0.0.10"), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "alice", "kb", NULL), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "bob", "kb2", "10.0.0.10"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_remove_user(cfg, "alice"), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "bob", "kb2", "10.0.0.10"), MQVPN_OK);
    mqvpn_config_free(cfg);
}

TEST(config_add_user_ip_rejects)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    const char *bad[] = {"10.0.0.256", "fd00::1", "0.0.0.0", ""};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "carol", "kc", bad[i]),
                  MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_remove_user(cfg, "carol"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "(global)", "kg", "10.0.0.10"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "(global)", "kg", NULL), MQVPN_OK);
    mqvpn_config_free(cfg);
}

TEST(config_add_user_rejects_long_name)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    char n63[64], n64[65], n70[71];
    memset(n63, 'p', 63);
    n63[63] = '\0';
    memset(n70, 'p', 70);
    n70[70] = '\0';
    memcpy(n64, n70, 64);
    n64[64] = '\0';
    ASSERT_EQ(mqvpn_config_add_user(cfg, n63, "k"), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_add_user(cfg, n64, "k"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_add_user(cfg, n70, "k"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, n64, "k", NULL), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, n70, "k", "10.0.0.9"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->n_users, 1);
    mqvpn_config_free(cfg);
}

TEST(config_users_json_long_name)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    char json[512];
    char p[64];
    memset(p, 'p', 63);
    p[63] = '\0';
    snprintf(json, sizeof(json),
             "{\"users\":[{\"name\":\"%s\",\"key\":\"k1\",\"ip\":\"10.0.0.10\"},"
             "{\"name\":\"%sx\",\"key\":\"k2\"}]}",
             p, p);
    ASSERT_NE(mqvpn_config_load_json(cfg, json), MQVPN_OK);
    mqvpn_config_free(cfg);
}

TEST(config_users_json_ip)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_load_json(
                  cfg, "{\"users\":[{\"name\":\"a\",\"key\":\"ka\",\"ip\":\"10.0.0.10\"},"
                       "\"b:kb:10.0.0.11\",{\"name\":\"c\",\"key\":\"x:y\"}]}"),
              MQVPN_OK);
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "z", "kz", "10.0.0.10"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "z", "kz", "10.0.0.11"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_add_user_ip(cfg, "z", "kz", "10.0.0.12"), MQVPN_OK);
    const char *bad[] = {
        "{\"users\":[{\"name\":\"a\",\"key\":\"ka\",\"ip\":5}]}",
        "{\"users\":[{\"name\":\"a\",\"key\":\"ka\",\"ip\":\"nope\"}]}",
        "{\"users\":[{\"name\":\"a\",\"key\":\"ka\",\"ip\":\"255.255.255.255junk\"}]}",
        "{\"users\":[\"c:x:y\"]}",
        "{\"users\":[\"c:kc:10.0.0.13/24\"]}",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        ASSERT_NE(mqvpn_config_load_json(cfg, bad[i]), MQVPN_OK);
    mqvpn_config_free(cfg);
}

TEST(config_add_user_max_capacity)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    char username[32];
    char key[32];

    for (int i = 0; i < MQVPN_MAX_USERS; i++) {
        snprintf(username, sizeof(username), "user-%d", i);
        snprintf(key, sizeof(key), "key-%d", i);
        ASSERT_EQ(mqvpn_config_add_user(cfg, username, key), MQVPN_OK);
    }
    ASSERT_EQ(cfg->n_users, MQVPN_MAX_USERS);
    ASSERT_EQ(mqvpn_config_add_user(cfg, "overflow", "overflow-key"),
              MQVPN_ERR_MAX_CLIENTS);

    mqvpn_config_free(cfg);
}

TEST(config_username_length)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_NOT_NULL(cfg);
    char name[65];
    memset(name, 'a', 63);
    name[63] = '\0';
    ASSERT_EQ(mqvpn_config_add_user(cfg, name, "original"), MQVPN_OK);
    name[63] = 'X';
    name[64] = '\0';
    ASSERT_EQ(mqvpn_config_add_user(cfg, name, "wrong"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->n_users, 1);
    ASSERT_STR_EQ(cfg->user_keys[0], "original");
    char json[256];
    snprintf(json, sizeof(json), "{\"users\":[{\"name\":\"%s\",\"key\":\"wrong\"}]}",
             name);
    ASSERT_EQ(mqvpn_config_load_json(cfg, json), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_load_json)
{
    const char *json = "{"
                       "\"server_host\":\"vpn.example.com\","
                       "\"server_port\":8443,"
                       "\"tls_server_name\":\"sni.example.com\","
                       "\"auth_key\":\"legacy-key\","
                       "\"insecure\":true,"
                       "\"multipath\":false,"
                       "\"reconnect_enable\":false,"
                       "\"reconnect_interval_sec\":11,"
                       "\"killswitch_hint\":true,"
                       "\"scheduler\":\"minrtt\","
                       "\"cc\":\"cubic\","
                       "\"init_max_path_id\":16,"
                       "\"mtu\":1400,"
                       "\"tun_mtu\":1350,"
                       "\"listen_addr\":\"0.0.0.0\","
                       "\"listen_port\":443,"
                       "\"subnet\":\"10.5.0.0/24\","
                       "\"subnet6\":\"fd00::/112\","
                       "\"tls_cert\":\"/tmp/cert.pem\","
                       "\"tls_key\":\"/tmp/key.pem\","
                       "\"max_clients\":99,"
                       "\"paths\":[\"eth0\",\"wlan0\"],"
                       "\"users\":[{\"name\":\"alice\",\"key\":\"a1\"},\"bob:b1\"]"
                       "}";

    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_load_json(cfg, json), MQVPN_OK);
    ASSERT_STR_EQ(cfg->server_host, "vpn.example.com");
    ASSERT_EQ(cfg->server_port, 8443);
    ASSERT_STR_EQ(cfg->tls_server_name, "sni.example.com");
    ASSERT_STR_EQ(cfg->auth_key, "legacy-key");
    ASSERT_EQ(cfg->insecure, 1);
    ASSERT_EQ(cfg->multipath, 0);
    ASSERT_EQ(cfg->reconnect_enable, 0);
    ASSERT_EQ(cfg->reconnect_interval_sec, 11);
    ASSERT_EQ(cfg->killswitch_hint, 1);
    ASSERT_EQ(cfg->scheduler, MQVPN_SCHED_MINRTT);
    ASSERT_EQ(cfg->cc, MQVPN_CC_CUBIC);
    ASSERT_EQ(cfg->init_max_path_id, 16);
    ASSERT_EQ(cfg->tun_mtu, 1350);
    ASSERT_STR_EQ(cfg->listen_addr, "0.0.0.0");
    ASSERT_EQ(cfg->listen_port, 443);
    ASSERT_STR_EQ(cfg->subnet, "10.5.0.0/24");
    ASSERT_STR_EQ(cfg->subnet6, "fd00::/112");
    ASSERT_STR_EQ(cfg->tls_cert, "/tmp/cert.pem");
    ASSERT_STR_EQ(cfg->tls_key, "/tmp/key.pem");
    ASSERT_EQ(cfg->max_clients, 99);
    ASSERT_EQ(cfg->n_users, 2);
    ASSERT_STR_EQ(cfg->user_names[0], "alice");
    ASSERT_STR_EQ(cfg->user_keys[0], "a1");
    ASSERT_STR_EQ(cfg->user_names[1], "bob");
    ASSERT_STR_EQ(cfg->user_keys[1], "b1");
    ASSERT_EQ(mqvpn_config_load_json(NULL, json), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, NULL), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_load_json_pin)
{
    static const char good[] = "I7FvtHlDziB1xdZGyn_LS3mEDKTQoCGvgGp4_4HRzvM";
    char json[256];
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"pin\":123}"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"pin\":\"abc\"}"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"pin\":\"\"}"), MQVPN_ERR_INVALID_ARG);
    /* 43 bytes that start with a NUL must not read as "clear the pin" */
    ASSERT_EQ(mqvpn_config_load_json(
                  cfg, "{\"pin\":\"\\u0000AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"Pin\":\"abc\"}"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->has_server_pin, 0);
    snprintf(json, sizeof(json), "{\"pin\":\"%s\"}", good);
    ASSERT_EQ(mqvpn_config_load_json(cfg, json), MQVPN_OK);
    ASSERT_EQ(cfg->has_server_pin, 1);
    mqvpn_config_free(cfg);
}

TEST(config_load_json_duplicate_users_last_wins)
{
    const char *json = "{"
                       "\"users\":[\"alice:old\", {\"name\":\"alice\",\"key\":\"new\"}]"
                       "}";

    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_load_json(cfg, json), MQVPN_OK);
    ASSERT_EQ(cfg->n_users, 1);
    ASSERT_STR_EQ(cfg->user_names[0], "alice");
    ASSERT_STR_EQ(cfg->user_keys[0], "new");
    mqvpn_config_free(cfg);
}

TEST(config_load_json_invalid_users)
{
    const char *json = "{"
                       "\"users\":[{\"name\":\"alice\"}]"
                       "}";

    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_load_json(cfg, json), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_load_json_users_brace_in_string_value)
{
    /* A '}' inside a string value must not be mistaken for the object's
     * closing brace (regression for the naive strchr(p, '}') scan). */
    const char *json = "{"
                       "\"users\":[{\"name\":\"a}b\",\"key\":\"k1\"},\"carol:c3\"]"
                       "}";

    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_load_json(cfg, json), MQVPN_OK);
    ASSERT_EQ(cfg->n_users, 2);
    ASSERT_STR_EQ(cfg->user_names[0], "a}b");
    ASSERT_STR_EQ(cfg->user_keys[0], "k1");
    ASSERT_STR_EQ(cfg->user_names[1], "carol");
    ASSERT_STR_EQ(cfg->user_keys[1], "c3");
    mqvpn_config_free(cfg);
}

TEST(config_load_json_invalid_tuning)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"init_max_path_id\":129}"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"cc\":\"reno\"}"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"mtu\":\"bad\"}"), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(api_json_syntax_error_rejected)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"mtu\":1400"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"mtu\":1400} x"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "[1]"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->tun_mtu, 0);
    mqvpn_config_free(cfg);
}

TEST(api_json_nested_and_duplicate)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"server_port\":4433}"), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"x\":{\"server_port\":1}}"), MQVPN_OK);
    ASSERT_EQ(cfg->server_port, 4433);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"server_port\":1,\"server_port\":2}"),
              MQVPN_OK);
    ASSERT_EQ(cfg->server_port, 1);
    mqvpn_config_free(cfg);
}

TEST(api_json_skip_vs_hard_error)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"server_port\":4433,\"max_clients\":7}"),
              MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_insecure(cfg, 1), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_scheduler(cfg, MQVPN_SCHED_MINRTT), MQVPN_OK);

    /* skip keys: a mistyped value leaves the field as it was */
    ASSERT_EQ(
        mqvpn_config_load_json(
            cfg, "{\"server_port\":\"x\",\"max_clients\":1.5,\"insecure\":\"yes\"}"),
        MQVPN_OK);
    ASSERT_EQ(cfg->server_port, 4433);
    ASSERT_EQ(cfg->max_clients, 7);
    ASSERT_EQ(cfg->insecure, 1);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"server_port\":4294967297}"), MQVPN_OK);
    ASSERT_EQ(cfg->server_port, 4433);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"scheduler\":7}"), MQVPN_OK);
    ASSERT_EQ(cfg->scheduler, MQVPN_SCHED_MINRTT);

    /* strict keys: a mistyped value is a hard error */
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"mtu\":1400.0}"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"mtu\":1.4e3}"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"init_max_path_id\":-1}"),
              MQVPN_ERR_INVALID_ARG);

    /* out of range: a hard error, like the other range-checked keys */
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"max_clients\":255}"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"max_clients\":0}"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->max_clients, 7);
    mqvpn_config_free(cfg);
}

TEST(api_json_redundant_ports_decoded_length)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    char list[1100], buf[2200];

    /* 254 characters after the trim pass, 255 do not */
    memset(list, '0', 250);
    strcpy(list + 250, "4200");
    snprintf(buf, sizeof(buf), "{\"redundant_ports\":\"%s\"}", list);
    ASSERT_EQ(mqvpn_config_load_json(cfg, buf), MQVPN_OK);
    ASSERT_EQ(cfg->n_redundant_ports, 1);
    ASSERT_EQ(cfg->redundant_ports[0], 4200);
    memset(list, '0', 251);
    strcpy(list + 251, "4200");
    snprintf(buf, sizeof(buf), "{\"redundant_ports\":\"%s\"}", list);
    ASSERT_EQ(mqvpn_config_load_json(cfg, buf), MQVPN_ERR_INVALID_ARG);

    /* 1022 decoded characters pass on their trimmed length, 1023 do not */
    memset(list, ' ', 1022);
    memcpy(list + 1000, "443", 3);
    list[1022] = '\0';
    snprintf(buf, sizeof(buf), "{\"redundant_ports\":\"%s\"}", list);
    ASSERT_EQ(mqvpn_config_load_json(cfg, buf), MQVPN_OK);
    ASSERT_EQ(cfg->n_redundant_ports, 1);
    ASSERT_EQ(cfg->redundant_ports[0], 443);
    list[1022] = ' ';
    list[1023] = '\0';
    snprintf(buf, sizeof(buf), "{\"redundant_ports\":\"%s\"}", list);
    ASSERT_EQ(mqvpn_config_load_json(cfg, buf), MQVPN_ERR_INVALID_ARG);

    /* the cap counts decoded characters: 1000 "\t" escapes are 1000, not 2000 */
    char *p = buf + snprintf(buf, sizeof(buf), "{\"redundant_ports\":\"");
    for (int i = 0; i < 1000; i++, p += 2)
        memcpy(p, "\\t", 2);
    snprintf(p, sizeof(buf) - (size_t)(p - buf), "4200%18s\"}", "");
    ASSERT_EQ(mqvpn_config_load_json(cfg, buf), MQVPN_OK);
    ASSERT_EQ(cfg->redundant_ports[0], 4200);

    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"redundant_ports\":\"a\\u0000b\"}"),
              MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(api_json_users_reset_and_partial)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_add_user(cfg, "alice", "a1"), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_add_user(cfg, "bob", "b2"), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"users\":[]}"), MQVPN_OK);
    ASSERT_EQ(cfg->n_users, 0);

    ASSERT_EQ(mqvpn_config_add_user(cfg, "alice", "a1"), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_add_user(cfg, "bob", "b2"), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"users\":\"x\"}"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->n_users, 2);
    ASSERT_STR_EQ(cfg->user_names[0], "alice");
    ASSERT_STR_EQ(cfg->user_names[1], "bob");

    /* a syntax error leaves the config untouched */
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"users\":[\"zed:1\","),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->n_users, 2);
    ASSERT_STR_EQ(cfg->user_names[0], "alice");
    ASSERT_STR_EQ(cfg->user_names[1], "bob");

    /* a bad element in valid JSON keeps the elements before it */
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"users\":[\"a:1\",5]}"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->n_users, 1);
    ASSERT_STR_EQ(cfg->user_names[0], "a");

    /* Long usernames must not turn into a different, truncated identity. */
    char name[201], key[201], longa[361], json[600];
    memset(name, 'n', 200);
    name[200] = '\0';
    memset(key, 'k', 200);
    key[200] = '\0';
    snprintf(json, sizeof(json), "{\"users\":[\"%s:%s\"]}", name, key);
    ASSERT_EQ(mqvpn_config_load_json(cfg, json), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->n_users, 0);
    memset(longa, 'a', 360);
    longa[360] = '\0';
    snprintf(json, sizeof(json), "{\"users\":[\"%s:k\"]}", longa);
    ASSERT_EQ(mqvpn_config_load_json(cfg, json), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_set_tls_server_name)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(cfg->tls_server_name[0], '\0');
    ASSERT_EQ(mqvpn_config_set_tls_server_name(cfg, "vpn.example.com"), MQVPN_OK);
    ASSERT_STR_EQ(cfg->tls_server_name, "vpn.example.com");
    ASSERT_EQ(mqvpn_config_set_tls_server_name(cfg, NULL), MQVPN_OK);
    ASSERT_EQ(cfg->tls_server_name[0], '\0');
    ASSERT_EQ(mqvpn_config_set_tls_server_name(NULL, "x"), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_set_insecure)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_insecure(cfg, 1), MQVPN_OK);
    ASSERT_EQ(cfg->insecure, 1);
    ASSERT_EQ(mqvpn_config_set_insecure(cfg, 0), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_insecure(NULL, 1), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_set_tun_mtu)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_tun_mtu(cfg, 0), MQVPN_OK);
    ASSERT_EQ(cfg->tun_mtu, 0);
    ASSERT_EQ(mqvpn_config_set_tun_mtu(cfg, 1280), MQVPN_OK);
    ASSERT_EQ(cfg->tun_mtu, 1280);
    ASSERT_EQ(mqvpn_config_set_tun_mtu(cfg, 1350), MQVPN_OK);
    ASSERT_EQ(cfg->tun_mtu, 1350);
    ASSERT_EQ(mqvpn_config_set_tun_mtu(cfg, 9000), MQVPN_OK);
    ASSERT_EQ(cfg->tun_mtu, 9000);
    ASSERT_EQ(mqvpn_config_set_tun_mtu(cfg, 1279), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_tun_mtu(cfg, 9001), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_tun_mtu(cfg, -1), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_tun_mtu(NULL, 1400), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_set_path_mtu)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(cfg->path_mtu, 0);
    ASSERT_EQ(mqvpn_config_set_path_mtu(cfg, 1500), MQVPN_OK);
    ASSERT_EQ(cfg->path_mtu, 1500);
    ASSERT_EQ(mqvpn_config_set_path_mtu(cfg, 0), MQVPN_OK);
    ASSERT_EQ(cfg->path_mtu, 0);
    ASSERT_EQ(mqvpn_config_set_path_mtu(cfg, 1279), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_path_mtu(cfg, 9001), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_path_mtu(NULL, 1500), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"path_mtu\":1492}"), MQVPN_OK);
    ASSERT_EQ(cfg->path_mtu, 1492);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"path_mtu\":100}"), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_set_scheduler)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_scheduler(cfg, MQVPN_SCHED_MINRTT), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_scheduler(cfg, MQVPN_SCHED_WLB), MQVPN_OK);
    ASSERT_EQ(cfg->scheduler, MQVPN_SCHED_WLB);
    ASSERT_EQ(mqvpn_config_set_scheduler(cfg, MQVPN_SCHED_BACKUP_FEC), MQVPN_OK);
    ASSERT_EQ(cfg->scheduler, MQVPN_SCHED_BACKUP_FEC);
    ASSERT_EQ(mqvpn_config_set_scheduler(cfg, (mqvpn_scheduler_t)99),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_scheduler(NULL, MQVPN_SCHED_WLB), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_sched_knob_setters)
{
    ASSERT_EQ(mqvpn_config_set_allow_client_scheduler(NULL, 1), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_request_server_scheduler(NULL, 1), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(cfg->allow_client_scheduler, 0);
    ASSERT_EQ(cfg->request_server_scheduler, 0);
    ASSERT_EQ(mqvpn_config_set_allow_client_scheduler(cfg, 5), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_request_server_scheduler(cfg, 5), MQVPN_OK);
    ASSERT_EQ(cfg->allow_client_scheduler, 1);
    ASSERT_EQ(cfg->request_server_scheduler, 1);
    mqvpn_config_free(cfg);
}

TEST(config_sched_knobs_from_json)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"allow_client_scheduler\":true,"
                                          "\"request_server_scheduler\":true}"),
              MQVPN_OK);
    ASSERT_EQ(cfg->allow_client_scheduler, 1);
    ASSERT_EQ(cfg->request_server_scheduler, 1);
    mqvpn_config_free(cfg);
}

TEST(config_set_cc)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_cc(cfg, MQVPN_CC_BBR2), MQVPN_OK);
    ASSERT_EQ(cfg->cc, MQVPN_CC_BBR2);
    ASSERT_EQ(mqvpn_config_set_cc(cfg, MQVPN_CC_BBR), MQVPN_OK);
    ASSERT_EQ(cfg->cc, MQVPN_CC_BBR);
    ASSERT_EQ(mqvpn_config_set_cc(cfg, MQVPN_CC_CUBIC), MQVPN_OK);
    ASSERT_EQ(cfg->cc, MQVPN_CC_CUBIC);
    ASSERT_EQ(mqvpn_config_set_cc(cfg, MQVPN_CC_NONE), MQVPN_OK);
    ASSERT_EQ(cfg->cc, MQVPN_CC_NONE);
    ASSERT_EQ(mqvpn_config_set_cc(cfg, (mqvpn_cc_t)99), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_cc(NULL, MQVPN_CC_BBR2), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_load_json_reinjection)
{
    mqvpn_config_t *cfg = mqvpn_config_new();

    /* absent keys keep the off/0 defaults (0 for the numeric fields means
     * "engine default" 110/500/20 at conn-settings build time — see
     * mqvpn_conn_settings.c; the opaque config itself stores 0). */
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{}"), MQVPN_OK);
    ASSERT_EQ(cfg->reinjection, MQVPN_REINJ_OFF);
    ASSERT_EQ(cfg->reinj_srtt_factor_pct, 0);
    ASSERT_EQ(cfg->reinj_hard_deadline_ms, 0);
    ASSERT_EQ(cfg->reinj_deadline_lower_bound_ms, 0);

    /* valid values land in the config */
    const char *json = "{"
                       "\"reinjection\":\"deadline\","
                       "\"reinjection_srtt_factor_pct\":150,"
                       "\"reinjection_hard_deadline_ms\":300,"
                       "\"reinjection_deadline_lower_bound_ms\":15"
                       "}";
    ASSERT_EQ(mqvpn_config_load_json(cfg, json), MQVPN_OK);
    ASSERT_EQ(cfg->reinjection, MQVPN_REINJ_DEADLINE);
    ASSERT_EQ(cfg->reinj_srtt_factor_pct, 150);
    ASSERT_EQ(cfg->reinj_hard_deadline_ms, 300);
    ASSERT_EQ(cfg->reinj_deadline_lower_bound_ms, 15);

    /* invalid mode string -> hard error (unlike the INI/main.c surface,
     * which warns and falls back to "off") */
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"reinjection\":\"bogus\"}"),
              MQVPN_ERR_INVALID_ARG);

    /* out-of-range numeric params -> hard error, both directions each */
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"reinjection_srtt_factor_pct\":99}"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"reinjection_srtt_factor_pct\":1001}"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"reinjection_hard_deadline_ms\":0}"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"reinjection_hard_deadline_ms\":60001}"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"reinjection_deadline_lower_bound_ms\":0}"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(
        mqvpn_config_load_json(cfg, "{\"reinjection_deadline_lower_bound_ms\":60001}"),
        MQVPN_ERR_INVALID_ARG);

    mqvpn_config_free(cfg);
}

TEST(config_set_redundant_validates)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    uint16_t p[17];
    ASSERT_EQ(cfg->redundant, 0);
    ASSERT_EQ(cfg->n_redundant_ports, 0);
    ASSERT_EQ(mqvpn_config_set_redundant(NULL, 1, NULL, 0), MQVPN_ERR_INVALID_ARG);
    for (int i = 0; i < 17; i++)
        p[i] = 4200;
    ASSERT_EQ(mqvpn_config_set_redundant(cfg, 1, p, 17), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_redundant(cfg, 1, NULL, 1), MQVPN_ERR_INVALID_ARG);
    uint16_t z[2] = {4200, 0};
    ASSERT_EQ(mqvpn_config_set_redundant(cfg, 1, z, 2), MQVPN_ERR_INVALID_ARG);
    uint16_t d[3] = {4200, 4200, 9000};
    ASSERT_EQ(mqvpn_config_set_redundant(cfg, 1, d, 3), MQVPN_OK);
    ASSERT_EQ(cfg->redundant, 1);
    ASSERT_EQ(cfg->n_redundant_ports, 2);
    ASSERT_EQ(cfg->redundant_ports[0], 4200);
    ASSERT_EQ(cfg->redundant_ports[1], 9000);
    ASSERT_EQ(mqvpn_config_set_redundant(cfg, 0, NULL, 0), MQVPN_OK);
    ASSERT_EQ(cfg->redundant, 0);
    ASSERT_EQ(cfg->n_redundant_ports, 0);
    mqvpn_config_free(cfg);
}

TEST(config_redundant_dedup)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(cfg->redundant_dedup, 1);
    ASSERT_EQ(mqvpn_config_set_redundant_dedup(NULL, 1), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_redundant_dedup(cfg, 0), MQVPN_OK);
    ASSERT_EQ(cfg->redundant_dedup, 0);
    ASSERT_EQ(mqvpn_config_set_redundant_dedup(cfg, 5), MQVPN_OK);
    ASSERT_EQ(cfg->redundant_dedup, 1);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"redundant_dedup\":false}"), MQVPN_OK);
    ASSERT_EQ(cfg->redundant_dedup, 0);
    mqvpn_config_free(cfg);
}

TEST(config_json_redundant)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    char buf[1400], longlist[512] = "", spaces[512] = "", huge[1200];
    for (int i = 0; i < 60; i++)
        strcat(longlist, "4200,");
    memset(spaces, ' ', 300);
    memset(huge, '1', 1100);
    huge[1100] = '\0';

    ASSERT_EQ(
        mqvpn_config_load_json(cfg, "{\"redundant\":true,\"redundant_ports\":\"4200\"}"),
        MQVPN_OK);
    ASSERT_EQ(cfg->redundant, 1);
    ASSERT_EQ(cfg->n_redundant_ports, 1);
    ASSERT_EQ(cfg->redundant_ports[0], 4200);

    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"redundant_ports\":\"x\"}"),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"redundant_ports\":[4200]}"),
              MQVPN_ERR_INVALID_ARG);
    snprintf(buf, sizeof(buf), "{\"redundant_ports\":\"%s\"}", longlist);
    ASSERT_EQ(mqvpn_config_load_json(cfg, buf), MQVPN_ERR_INVALID_ARG);
    snprintf(buf, sizeof(buf), "{\"redundant_ports\":\"%sabc\"}", spaces);
    ASSERT_EQ(mqvpn_config_load_json(cfg, buf), MQVPN_ERR_INVALID_ARG);
    snprintf(buf, sizeof(buf), "{\"redundant_ports\":\"%s\"}", huge);
    ASSERT_EQ(mqvpn_config_load_json(cfg, buf), MQVPN_ERR_INVALID_ARG);
    snprintf(buf, sizeof(buf), "{\"redundant_ports\":\"%s4200\"}", spaces);
    ASSERT_EQ(mqvpn_config_load_json(cfg, buf), MQVPN_OK);
    ASSERT_EQ(cfg->n_redundant_ports, 1);
    mqvpn_config_free(cfg);
}

TEST(config_json_reinjection_dgram_rejected)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_load_json(cfg, "{\"reinjection\":\"dgram\"}"),
              MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_set_reinjection)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_reinjection(cfg, MQVPN_REINJ_DEADLINE), MQVPN_OK);
    ASSERT_EQ(cfg->reinjection, MQVPN_REINJ_DEADLINE);
    ASSERT_EQ(mqvpn_config_set_reinjection(cfg, MQVPN_REINJ_DEADLINE), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_reinjection(cfg, (mqvpn_reinjection_t)3),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->reinjection, MQVPN_REINJ_DEADLINE); /* previous value kept */
    ASSERT_EQ(mqvpn_config_set_reinjection(cfg, MQVPN_REINJ_OFF), MQVPN_OK);
    ASSERT_EQ(cfg->reinjection, MQVPN_REINJ_OFF);
    ASSERT_EQ(mqvpn_config_set_reinjection(cfg, (mqvpn_reinjection_t)99),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_reinjection(NULL, MQVPN_REINJ_DEADLINE),
              MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_set_reinjection_deadline_params)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_reinjection_deadline_params(cfg, 150, 300, 15), MQVPN_OK);
    ASSERT_EQ(cfg->reinj_srtt_factor_pct, 150);
    ASSERT_EQ(cfg->reinj_hard_deadline_ms, 300);
    ASSERT_EQ(cfg->reinj_deadline_lower_bound_ms, 15);

    /* range boundaries, both directions, each parameter independently */
    ASSERT_EQ(mqvpn_config_set_reinjection_deadline_params(cfg, 99, 300, 15),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_reinjection_deadline_params(cfg, 1001, 300, 15),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_reinjection_deadline_params(cfg, 150, 0, 15),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_reinjection_deadline_params(cfg, 150, 60001, 15),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_reinjection_deadline_params(cfg, 150, 300, 0),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_reinjection_deadline_params(cfg, 150, 300, 60001),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_reinjection_deadline_params(NULL, 150, 300, 15),
              MQVPN_ERR_INVALID_ARG);

    /* boundary values themselves are valid (inclusive range) */
    ASSERT_EQ(mqvpn_config_set_reinjection_deadline_params(cfg, 100, 1, 1), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_reinjection_deadline_params(cfg, 1000, 60000, 60000),
              MQVPN_OK);
    mqvpn_config_free(cfg);
}

TEST(config_set_init_max_path_id)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_init_max_path_id(cfg, 0), MQVPN_OK);
    ASSERT_EQ(cfg->init_max_path_id, 0);
    ASSERT_EQ(mqvpn_config_set_init_max_path_id(cfg, MQVPN_INIT_MAX_PATH_ID_MAX),
              MQVPN_OK);
    ASSERT_EQ(cfg->init_max_path_id, MQVPN_INIT_MAX_PATH_ID_MAX);
    ASSERT_EQ(mqvpn_config_set_init_max_path_id(cfg, MQVPN_INIT_MAX_PATH_ID_MAX + 1),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_init_max_path_id(NULL, 1), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_set_log_level)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_log_level(cfg, MQVPN_LOG_DEBUG), MQVPN_OK);
    ASSERT_EQ(cfg->log_level, MQVPN_LOG_DEBUG);
    ASSERT_EQ(mqvpn_config_set_log_level(cfg, MQVPN_LOG_ERROR), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_log_level(NULL, MQVPN_LOG_DEBUG), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_set_reconnect)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_reconnect(cfg, 1, 5), MQVPN_OK);
    ASSERT_EQ(cfg->reconnect_enable, 1);
    ASSERT_EQ(cfg->reconnect_interval_sec, 5);
    ASSERT_EQ(mqvpn_config_set_reconnect(cfg, 0, 0), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_reconnect(NULL, 1, 5), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_set_killswitch_hint)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_killswitch_hint(cfg, 1), MQVPN_OK);
    ASSERT_EQ(cfg->killswitch_hint, 1);
    ASSERT_EQ(mqvpn_config_set_killswitch_hint(cfg, 0), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_killswitch_hint(NULL, 1), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_set_listen)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_listen(cfg, "0.0.0.0", 443), MQVPN_OK);
    ASSERT_STR_EQ(cfg->listen_addr, "0.0.0.0");
    ASSERT_EQ(cfg->listen_port, 443);
    ASSERT_EQ(mqvpn_config_set_listen(NULL, "0.0.0.0", 443), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_set_subnet)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_subnet(cfg, "10.0.0.0/24"), MQVPN_OK);
    ASSERT_STR_EQ(cfg->subnet, "10.0.0.0/24");
    ASSERT_EQ(mqvpn_config_set_subnet6(cfg, "fd00::/112"), MQVPN_OK);
    ASSERT_STR_EQ(cfg->subnet6, "fd00::/112");
    ASSERT_EQ(mqvpn_config_set_subnet(NULL, "10.0.0.0/24"), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_subnet6(NULL, "fd00::/112"), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_set_tls_cert)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_tls_cert(cfg, "/path/cert.pem", "/path/key.pem"),
              MQVPN_OK);
    ASSERT_STR_EQ(cfg->tls_cert, "/path/cert.pem");
    ASSERT_STR_EQ(cfg->tls_key, "/path/key.pem");
    ASSERT_EQ(mqvpn_config_set_tls_cert(NULL, "/path/cert.pem", "/path/key.pem"),
              MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_set_max_clients)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_max_clients(cfg, 128), MQVPN_OK);
    ASSERT_EQ(cfg->max_clients, 128);
    ASSERT_EQ(mqvpn_config_set_max_clients(NULL, 128), MQVPN_ERR_INVALID_ARG);

    /* 1..254 (the address pool size); anything else is refused, value kept */
    ASSERT_EQ(mqvpn_config_set_max_clients(cfg, 1), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_max_clients(cfg, 254), MQVPN_OK);
    ASSERT_EQ(cfg->max_clients, 254);
    ASSERT_EQ(mqvpn_config_set_max_clients(cfg, 255), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_max_clients(cfg, 0), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_max_clients(cfg, -1), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->max_clients, 254);
    mqvpn_config_free(cfg);
}

TEST(config_set_multipath)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(mqvpn_config_set_multipath(cfg, 1), MQVPN_OK);
    ASSERT_EQ(cfg->multipath, 1);
    ASSERT_EQ(mqvpn_config_set_multipath(cfg, 0), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_multipath(NULL, 1), MQVPN_ERR_INVALID_ARG);
    mqvpn_config_free(cfg);
}

TEST(config_set_hybrid)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    /* Defaults from mqvpn_hybrid_config_default() */
    ASSERT_EQ(cfg->hybrid.enabled, 0);
    ASSERT_EQ(cfg->hybrid.tcp_mode, MQVPN_HYBRID_TCP_AUTO);
    ASSERT_EQ(cfg->hybrid.tcp_max_flows, 256);
    ASSERT_EQ(cfg->hybrid.tcp_idle_timeout_sec, 300);

    ASSERT_EQ(mqvpn_config_set_hybrid_enabled(cfg, 1), MQVPN_OK);
    ASSERT_EQ(cfg->hybrid.enabled, 1);
    ASSERT_EQ(mqvpn_config_set_hybrid_enabled(NULL, 1), MQVPN_ERR_INVALID_ARG);

    ASSERT_EQ(mqvpn_config_set_hybrid_tcp_mode(cfg, 1), MQVPN_OK);
    ASSERT_EQ(cfg->hybrid.tcp_mode, MQVPN_HYBRID_TCP_RAW);
    ASSERT_EQ(mqvpn_config_set_hybrid_tcp_mode(cfg, 3), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_hybrid_tcp_mode(cfg, -1), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->hybrid.tcp_mode, MQVPN_HYBRID_TCP_RAW); /* rejected → unchanged */
    ASSERT_EQ(mqvpn_config_set_hybrid_tcp_mode(NULL, 0), MQVPN_ERR_INVALID_ARG);

    ASSERT_EQ(mqvpn_config_set_hybrid_limits(cfg, 128, 60), MQVPN_OK);
    ASSERT_EQ(cfg->hybrid.tcp_max_flows, 128);
    ASSERT_EQ(cfg->hybrid.tcp_idle_timeout_sec, 60);
    ASSERT_EQ(mqvpn_config_set_hybrid_limits(cfg, 0, 60), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->hybrid.tcp_max_flows, 128); /* rejected → unchanged */
    ASSERT_EQ(mqvpn_config_set_hybrid_limits(NULL, 128, 60), MQVPN_ERR_INVALID_ARG);

    ASSERT_EQ(mqvpn_config_set_hybrid_connect_timeout(cfg, 20), MQVPN_OK);
    ASSERT_EQ(cfg->hybrid.tcp_connect_timeout_sec, 20);
    ASSERT_EQ(mqvpn_config_set_hybrid_connect_timeout(cfg, 0), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->hybrid.tcp_connect_timeout_sec, 20); /* rejected → unchanged */
    ASSERT_EQ(mqvpn_config_set_hybrid_connect_timeout(NULL, 5), MQVPN_ERR_INVALID_ARG);

    ASSERT_EQ(mqvpn_config_set_hybrid_max_global_flows(cfg, 8192), MQVPN_OK);
    ASSERT_EQ(cfg->hybrid.tcp_max_global_flows, 8192);
    ASSERT_EQ(mqvpn_config_set_hybrid_max_global_flows(cfg, 0), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->hybrid.tcp_max_global_flows, 8192); /* rejected → unchanged */
    ASSERT_EQ(mqvpn_config_set_hybrid_max_global_flows(NULL, 1), MQVPN_ERR_INVALID_ARG);

    /* [Advanced] RecvRateLimit setter (client-only knob; 0 = off).
     * Values above MQVPN_RECV_RATE_LIMIT_MAX are rejected: they would
     * overflow xquic's rate x srtt(us) u64 window product and pin the
     * receive window at the minimum instead of raising it. */
    ASSERT_EQ(mqvpn_config_set_recv_rate_limit(cfg, 125000000ULL), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_recv_rate_limit(cfg, MQVPN_RECV_RATE_LIMIT_MAX), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_recv_rate_limit(cfg, MQVPN_RECV_RATE_LIMIT_MAX + 1),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(cfg->recv_rate_limit, MQVPN_RECV_RATE_LIMIT_MAX); /* unchanged */
    ASSERT_EQ(mqvpn_config_set_recv_rate_limit(cfg, 0), MQVPN_OK);
    ASSERT_EQ(mqvpn_config_set_recv_rate_limit(NULL, 1), MQVPN_ERR_INVALID_ARG);

    mqvpn_config_free(cfg);
}

TEST(config_set_udp_gso)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_NOT_NULL(cfg);
    ASSERT_EQ(cfg->udp_gso, 1); /* default true */
    ASSERT_EQ(mqvpn_config_set_udp_gso(NULL, 1), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_udp_gso(cfg, 0), MQVPN_OK);
    ASSERT_EQ(cfg->udp_gso, 0);
    ASSERT_EQ(mqvpn_config_set_udp_gso(cfg, 5), MQVPN_OK);
    ASSERT_EQ(cfg->udp_gso, 1); /* nonzero normalizes to 1 */

    mqvpn_config_free(cfg);
}

TEST(config_set_bbr2_flags)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_NOT_NULL(cfg);
    ASSERT_EQ(cfg->bbr2_fast_convergence, 1);    /* default on */
    ASSERT_EQ(cfg->bbr2_rttvar_compensation, 1); /* default on */
    ASSERT_EQ(mqvpn_config_set_bbr2_fast_convergence(NULL, 0), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_bbr2_rttvar_compensation(NULL, 0), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_config_set_bbr2_fast_convergence(cfg, 0), MQVPN_OK);
    ASSERT_EQ(cfg->bbr2_fast_convergence, 0);
    ASSERT_EQ(cfg->bbr2_rttvar_compensation, 1); /* independent */
    ASSERT_EQ(mqvpn_config_set_bbr2_rttvar_compensation(cfg, 0), MQVPN_OK);
    ASSERT_EQ(cfg->bbr2_rttvar_compensation, 0);
    ASSERT_EQ(mqvpn_config_set_bbr2_fast_convergence(cfg, 7), MQVPN_OK);
    ASSERT_EQ(cfg->bbr2_fast_convergence, 1); /* nonzero normalizes to 1 */
    ASSERT_EQ(mqvpn_config_set_bbr2_rttvar_compensation(cfg, 7), MQVPN_OK);
    ASSERT_EQ(cfg->bbr2_rttvar_compensation, 1);

    mqvpn_config_free(cfg);
}

/* ── Callback ABI tests ── */

TEST(callbacks_abi_init)
{
    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    ASSERT_EQ(cbs.abi_version, MQVPN_CALLBACKS_ABI_VERSION);
    ASSERT_EQ(cbs.struct_size, sizeof(mqvpn_client_callbacks_t));
    ASSERT_NULL(cbs.tun_output);
    ASSERT_NULL(cbs.tunnel_config_ready);
}

TEST(server_callbacks_abi_init)
{
    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    ASSERT_EQ(cbs.abi_version, MQVPN_CALLBACKS_ABI_VERSION);
    ASSERT_EQ(cbs.struct_size, sizeof(mqvpn_server_callbacks_t));
}

/* ── Error string tests ── */

TEST(error_string)
{
    ASSERT_STR_EQ(mqvpn_error_string(MQVPN_OK), "OK");
    ASSERT_STR_EQ(mqvpn_error_string(MQVPN_ERR_INVALID_ARG), "invalid argument");
    ASSERT_STR_EQ(mqvpn_error_string(MQVPN_ERR_NO_MEMORY), "out of memory");
    ASSERT_STR_EQ(mqvpn_error_string(MQVPN_ERR_ENGINE), "engine error");
    ASSERT_STR_EQ(mqvpn_error_string(MQVPN_ERR_AGAIN), "back-pressure");
    ASSERT_STR_EQ(mqvpn_error_string(MQVPN_ERR_ABI_MISMATCH), "ABI mismatch");
    ASSERT_STR_EQ(mqvpn_error_string(MQVPN_ERR_INVALID_STATE), "invalid state");
    /* Unknown error code */
    ASSERT_NOT_NULL(mqvpn_error_string((mqvpn_error_t)-99));
}

TEST(client_state_string)
{
    /* The CLI logs these names; e2e scripts grep "state: .* CLOSED". */
    ASSERT_STR_EQ(mqvpn_client_state_string(MQVPN_STATE_IDLE), "IDLE");
    ASSERT_STR_EQ(mqvpn_client_state_string(MQVPN_STATE_CONNECTING), "CONNECTING");
    ASSERT_STR_EQ(mqvpn_client_state_string(MQVPN_STATE_AUTHENTICATING),
                  "AUTHENTICATING");
    ASSERT_STR_EQ(mqvpn_client_state_string(MQVPN_STATE_TUNNEL_READY), "TUNNEL_READY");
    ASSERT_STR_EQ(mqvpn_client_state_string(MQVPN_STATE_ESTABLISHED), "ESTABLISHED");
    ASSERT_STR_EQ(mqvpn_client_state_string(MQVPN_STATE_RECONNECTING), "RECONNECTING");
    ASSERT_STR_EQ(mqvpn_client_state_string(MQVPN_STATE_CLOSED), "CLOSED");
    ASSERT_STR_EQ(mqvpn_client_state_string(MQVPN_STATE__COUNT), "?");
    ASSERT_STR_EQ(mqvpn_client_state_string((mqvpn_client_state_t)-1), "?");
}

/* ── Version string test ── */

#define STRINGIFY2(x) #x
#define STRINGIFY(x)  STRINGIFY2(x)
#define EXPECTED_VERSION           \
    STRINGIFY(MQVPN_VERSION_MAJOR) \
    "." STRINGIFY(MQVPN_VERSION_MINOR) "." STRINGIFY(MQVPN_VERSION_PATCH)

TEST(version_string)
{
    const char *v = mqvpn_version_string();
    ASSERT_NOT_NULL(v);
    ASSERT_NOT_NULL(strstr(v, EXPECTED_VERSION));
}

/* ── Client lifecycle (without xquic — expects NULL due to engine init failure) ── */

/* ── Mock callbacks ── */

static int g_state_change_count = 0;
static mqvpn_client_state_t g_last_old_state;
static mqvpn_client_state_t g_last_new_state;

static int g_path_event_count = 0;
static mqvpn_path_handle_t g_last_path_event_handle;
static mqvpn_path_status_t g_last_path_event_status;

static void
dummy_tun_output(const uint8_t *p, size_t l, void *u)
{
    (void)p;
    (void)l;
    (void)u;
}
static void
dummy_config_ready(const mqvpn_tunnel_info_t *i, void *u)
{
    (void)i;
    (void)u;
}
static void
mock_state_changed(mqvpn_client_state_t old_s, mqvpn_client_state_t new_s, void *u)
{
    (void)u;
    g_state_change_count++;
    g_last_old_state = old_s;
    g_last_new_state = new_s;
}
static void
mock_path_event(mqvpn_path_handle_t h, mqvpn_path_status_t s, void *u)
{
    (void)u;
    g_path_event_count++;
    g_last_path_event_handle = h;
    g_last_path_event_status = s;
}

/* 1024 lines: the connect tests emit a few dozen at the default level; a
 * capture overflow would silently undercount, so keep generous headroom. */
static char g_log_lines[1024][256];
static mqvpn_log_level_t g_log_levels[1024];
static int g_log_n;

static void
mock_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)user_ctx;
    if (g_log_n < 1024) {
        g_log_levels[g_log_n] = level;
        snprintf(g_log_lines[g_log_n++], 256, "%s", msg);
    }
}

static int
mock_log_count_containing(const char *needle)
{
    int n = 0;
    for (int i = 0; i < g_log_n; i++)
        if (strstr(g_log_lines[i], needle)) n++;
    return n;
}

/* Helper: create a valid client for lifecycle tests */
static mqvpn_client_t *
make_test_client(void)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "1.2.3.4", 443);

    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = dummy_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;
    cbs.state_changed = mock_state_changed;
    cbs.path_event = mock_path_event;

    mqvpn_client_t *c = mqvpn_client_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    return c;
}

/* One fake transport per slot the tests create; index = order of creation.
 * Ring invariant: no test may hold more than MQVPN_MAX_PATHS + 2 fakes live
 * on one client at once, or a later next_fake() would re-init one still
 * owned by that client. */
static fake_transport_t g_fake[MQVPN_MAX_PATHS + 2];
static int g_fake_next;

static fake_transport_t *
next_fake(void)
{
    fake_transport_t *t = &g_fake[g_fake_next++ % (MQVPN_MAX_PATHS + 2)];
    fake_transport_init(t);
    return t;
}

static mqvpn_path_handle_t
add_fake_path(mqvpn_client_t *c, const mqvpn_path_desc_t *desc, fake_transport_t **out)
{
    fake_transport_t *t = next_fake();
    if (out) *out = t;
    return mqvpn_client_add_path(c, desc, fake_path_ops(), t, NULL);
}

TEST(client_new_null_args)
{
    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = dummy_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;

    /* NULL config */
    ASSERT_NULL(mqvpn_client_new(NULL, &cbs, NULL));

    /* NULL callbacks */
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "1.2.3.4", 443);
    ASSERT_NULL(mqvpn_client_new(cfg, NULL, NULL));
    mqvpn_config_free(cfg);
}

TEST(client_new_missing_required_callbacks)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "1.2.3.4", 443);

    /* Missing tun_output */
    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tunnel_config_ready = dummy_config_ready;
    ASSERT_NULL(mqvpn_client_new(cfg, &cbs, NULL));

    /* Missing tunnel_config_ready */
    cbs = (mqvpn_client_callbacks_t)MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = dummy_tun_output;
    ASSERT_NULL(mqvpn_client_new(cfg, &cbs, NULL));

    mqvpn_config_free(cfg);
}

TEST(client_new_abi_mismatch)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "1.2.3.4", 443);

    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = dummy_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;
    cbs.abi_version = 99; /* wrong version */

    ASSERT_NULL(mqvpn_client_new(cfg, &cbs, NULL));

    mqvpn_config_free(cfg);
}

static int g_red_calls, g_red_paused;

static void
mock_redundant_copies(int paused, void *user_ctx)
{
    (void)user_ctx;
    g_red_calls++;
    g_red_paused = paused;
}

static mqvpn_client_t *
make_redundant_cb_client(uint32_t struct_size)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "1.2.3.4", 443);
    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.struct_size = struct_size;
    cbs.tun_output = dummy_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;
    cbs.redundant_copies = mock_redundant_copies;
    mqvpn_client_t *c = mqvpn_client_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    return c;
}

TEST(client_redundant_copies_callback)
{
    mqvpn_client_t *c = make_redundant_cb_client(sizeof(mqvpn_client_callbacks_t));
    ASSERT_NOT_NULL(c);
    g_red_calls = 0;
    mqvpn_client_test_report_redundant_mode(c, 1);
    ASSERT_EQ(g_red_calls, 1);
    ASSERT_EQ(g_red_paused, 1);
    mqvpn_client_test_report_redundant_mode(c, -1);
    ASSERT_EQ(g_red_calls, 2);
    ASSERT_EQ(g_red_paused, 0);
    mqvpn_client_test_report_redundant_mode(c, 0);
    ASSERT_EQ(g_red_calls, 2);
    mqvpn_client_destroy(c);

    /* a caller built before the field existed: its struct_size ends before it */
    c = make_redundant_cb_client(
        (uint32_t)offsetof(mqvpn_client_callbacks_t, redundant_copies));
    ASSERT_NOT_NULL(c);
    mqvpn_client_test_report_redundant_mode(c, 1);
    mqvpn_client_test_report_redundant_mode(c, -1);
    ASSERT_EQ(g_red_calls, 2);
    mqvpn_client_destroy(c);

    /* no callback set */
    c = make_test_client();
    ASSERT_NOT_NULL(c);
    mqvpn_client_test_report_redundant_mode(c, 1);
    mqvpn_client_test_report_redundant_mode(c, -1);
    ASSERT_EQ(g_red_calls, 2);
    mqvpn_client_destroy(c);
}

TEST(client_destroy_null)
{
    /* Must not crash */
    mqvpn_client_destroy(NULL);
}

/* ── Client lifecycle: connect / state / disconnect ── */

TEST(client_new_creates_idle)
{
    mqvpn_client_t *c = make_test_client();
    ASSERT_NOT_NULL(c);
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_IDLE);
    mqvpn_client_destroy(c);
}

TEST(client_connect_transitions_to_connecting)
{
    mqvpn_client_t *c = make_test_client();
    g_state_change_count = 0;

    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_CONNECTING);
    ASSERT_EQ(g_state_change_count, 1);
    ASSERT_EQ(g_last_old_state, MQVPN_STATE_IDLE);
    ASSERT_EQ(g_last_new_state, MQVPN_STATE_CONNECTING);

    mqvpn_client_destroy(c);
}

TEST(client_connect_from_invalid_state)
{
    mqvpn_client_t *c = make_test_client();

    /* connect once → CONNECTING */
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);
    /* connect again from CONNECTING → invalid */
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_ERR_INVALID_ARG);

    mqvpn_client_destroy(c);
}

TEST(client_disconnect_from_connecting)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_client_connect(c);
    g_state_change_count = 0;

    ASSERT_EQ(mqvpn_client_disconnect(c), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_CLOSED);
    ASSERT_EQ(g_state_change_count, 1);
    ASSERT_EQ(g_last_new_state, MQVPN_STATE_CLOSED);

    mqvpn_client_destroy(c);
}

TEST(client_disconnect_from_idle)
{
    mqvpn_client_t *c = make_test_client();
    /* disconnect from IDLE is no-op (already stopped) */
    ASSERT_EQ(mqvpn_client_disconnect(c), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_IDLE);
    mqvpn_client_destroy(c);
}

TEST(client_tick_null_safety)
{
    ASSERT_EQ(mqvpn_client_tick(NULL), MQVPN_ERR_INVALID_ARG);
}

TEST(client_tick_ok)
{
    mqvpn_client_t *c = make_test_client();
    ASSERT_EQ(mqvpn_client_tick(c), MQVPN_OK);
    mqvpn_client_destroy(c);
}

/* The client announces the BBR2 flag set it handed xquic. Driven through
 * mqvpn_client_connect so the line proves the config -> conn-settings input
 * wiring at the call site, not just the builder. */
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
bbr2_flags_logged_for(int fast_convergence, int rttvar_compensation, const char *want)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "1.2.3.4", 443);
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);
    if (fast_convergence >= 0)
        mqvpn_config_set_bbr2_fast_convergence(cfg, fast_convergence);
    if (rttvar_compensation >= 0)
        mqvpn_config_set_bbr2_rttvar_compensation(cfg, rttvar_compensation);
    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = dummy_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;
    cbs.log = bbr2_flags_log;

    g_bbr2_lines = 0;
    g_bbr2_line[0] = '\0';
    mqvpn_client_t *c = mqvpn_client_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    if (!c) return 0;
    int ok = mqvpn_client_connect(c) == MQVPN_OK && g_bbr2_lines == 1 &&
             strcmp(g_bbr2_line, want) == 0;
    if (!ok)
        fprintf(stderr, "    bbr2 flags: lines=%d got='%s' want='%s'\n", g_bbr2_lines,
                g_bbr2_line, want);
    mqvpn_client_destroy(c);
    return ok;
}

TEST(client_logs_bbr2_flags)
{
    ASSERT_EQ(bbr2_flags_logged_for(
                  -1, -1, "bbr2 flags: fast_convergence=on rttvar_compensation=on"),
              1);
    ASSERT_EQ(bbr2_flags_logged_for(
                  0, -1, "bbr2 flags: fast_convergence=off rttvar_compensation=on"),
              1);
    ASSERT_EQ(bbr2_flags_logged_for(
                  -1, 0, "bbr2 flags: fast_convergence=on rttvar_compensation=off"),
              1);
    ASSERT_EQ(bbr2_flags_logged_for(
                  0, 0, "bbr2 flags: fast_convergence=off rttvar_compensation=off"),
              1);
}

/* ── Query functions ── */

TEST(client_get_state_null)
{
    ASSERT_EQ(mqvpn_client_get_state(NULL), MQVPN_STATE_CLOSED);
}

TEST(client_get_stats)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_stats_t stats;

    ASSERT_EQ(mqvpn_client_get_stats(c, &stats), MQVPN_OK);
    ASSERT_EQ(stats.struct_size, sizeof(mqvpn_stats_t));
    ASSERT_EQ(stats.bytes_tx, 0);
    ASSERT_EQ(stats.bytes_rx, 0);

    /* NULL args */
    ASSERT_EQ(mqvpn_client_get_stats(NULL, &stats), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_client_get_stats(c, NULL), MQVPN_ERR_INVALID_ARG);

    mqvpn_client_destroy(c);
}

TEST(client_get_interest)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_interest_t interest;

    ASSERT_EQ(mqvpn_client_get_interest(c, &interest), MQVPN_OK);
    ASSERT_EQ(interest.struct_size, sizeof(mqvpn_interest_t));
    /* next_timer_ms >= 1 */
    ASSERT_EQ(interest.next_timer_ms >= 1, 1);
    /* tun not active yet */
    ASSERT_EQ(interest.tun_readable, 0);
    /* idle since not established */
    ASSERT_EQ(interest.is_idle, 1);

    /* NULL args */
    ASSERT_EQ(mqvpn_client_get_interest(NULL, &interest), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_client_get_interest(c, NULL), MQVPN_ERR_INVALID_ARG);

    mqvpn_client_destroy(c);
}

TEST(client_get_reorder_stats_null_args)
{
    mqvpn_reorder_stats_t st;
    ASSERT_EQ(mqvpn_client_get_reorder_stats(NULL, &st), -1);
    mqvpn_client_t *c = make_test_client();
    ASSERT_NOT_NULL(c);
    ASSERT_EQ(mqvpn_client_get_reorder_stats(c, NULL), -1);
    mqvpn_client_destroy(c);
}

TEST(client_get_reorder_stats_zero_fill_when_unconnected)
{
    mqvpn_client_t *c = make_test_client();
    ASSERT_NOT_NULL(c);

    mqvpn_reorder_stats_t st;
    memset(&st, 0xAB, sizeof(st));
    ASSERT_EQ(mqvpn_client_get_reorder_stats(c, &st), 0);
    ASSERT_EQ(st.delivered_count, 0u);
    ASSERT_EQ(st.gap_count, 0u);
    ASSERT_EQ(st.gap_filled_count, 0u);
    ASSERT_EQ(st.residence_max_us, 0u);

    mqvpn_client_destroy(c);
}

/* ── Path management ── */

TEST(client_add_path)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_desc_t desc = {0};
    desc.struct_size = sizeof(desc);
    snprintf(desc.iface, sizeof(desc.iface), "eth0");

    mqvpn_path_handle_t h = add_fake_path(c, &desc, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    /* Query paths */
    mqvpn_path_info_t info[4];
    int n = 0;
    ASSERT_EQ(mqvpn_client_get_paths(c, info, 4, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(info[0].handle, h);
    ASSERT_EQ(info[0].status, MQVPN_PATH_PENDING);
    ASSERT_STR_EQ(info[0].name, "eth0");

    mqvpn_client_destroy(c);
}

TEST(path_initial_stats_zero)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_desc_t desc = {0};
    desc.struct_size = sizeof(desc);
    snprintf(desc.iface, sizeof(desc.iface), "wlan0");
    add_fake_path(c, &desc, NULL);

    mqvpn_path_info_t info[4];
    int n = 0;
    ASSERT_EQ(mqvpn_client_get_paths(c, info, 4, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(info[0].bytes_tx, 0);
    ASSERT_EQ(info[0].bytes_rx, 0);
    ASSERT_EQ(info[0].srtt_ms, 0);

    mqvpn_client_destroy(c);
}

TEST(path_stats_after_recv)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_desc_t desc = {0};
    desc.struct_size = sizeof(desc);
    snprintf(desc.iface, sizeof(desc.iface), "wlan0");
    mqvpn_path_handle_t h = add_fake_path(c, &desc, NULL);

    /* Feed some bytes — xquic won't parse this, but bytes_rx should count */
    uint8_t pkt[100];
    memset(pkt, 0xAB, sizeof(pkt));
    mqvpn_client_on_socket_recv(c, h, pkt, sizeof(pkt), NULL, 0);

    mqvpn_path_info_t info[4];
    int n = 0;
    ASSERT_EQ(mqvpn_client_get_paths(c, info, 4, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(info[0].bytes_rx, 100);

    mqvpn_client_destroy(c);
}

/* The session counter is the socket's, like bytes_tx: it sees every lane. */
TEST(session_rx_counts_wire_bytes)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    uint8_t pkt[100];
    memset(pkt, 0xAB, sizeof(pkt));
    mqvpn_client_on_socket_recv(c, h, pkt, sizeof(pkt), NULL, 0);

    mqvpn_stats_t st;
    ASSERT_EQ(mqvpn_client_get_stats(c, &st), MQVPN_OK);
    ASSERT_EQ(st.bytes_rx, 100);

    mqvpn_client_destroy(c);
}

/* Removing a path and adding another never takes bytes off the session total. */
TEST(session_rx_survives_path_readd)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_desc_t desc = {0};
    desc.struct_size = sizeof(desc);
    snprintf(desc.iface, sizeof(desc.iface), "eth0");
    mqvpn_path_handle_t h = add_fake_path(c, &desc, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    uint8_t pkt[100];
    memset(pkt, 0xAB, sizeof(pkt));
    mqvpn_client_on_socket_recv(c, h, pkt, 100, NULL, 0);
    ASSERT_EQ(mqvpn_client_remove_path(c, h), MQVPN_OK);

    mqvpn_path_handle_t h2 = add_fake_path(c, &desc, NULL);
    ASSERT_NE(h2, (mqvpn_path_handle_t)-1);
    mqvpn_client_on_socket_recv(c, h2, pkt, 50, NULL, 0);

    mqvpn_stats_t st;
    ASSERT_EQ(mqvpn_client_get_stats(c, &st), MQVPN_OK);
    ASSERT_EQ(st.bytes_rx, 150);

    mqvpn_client_destroy(c);
}

TEST(get_paths_null_safety)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_info_t info[4];
    int n = 0;

    ASSERT_EQ(mqvpn_client_get_paths(NULL, info, 4, &n), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_client_get_paths(c, NULL, 4, &n), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_client_get_paths(c, info, 4, NULL), MQVPN_ERR_INVALID_ARG);

    mqvpn_client_destroy(c);
}

/* What a platform sees in the path table after each lifecycle step. */
TEST(get_paths_lifetime)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_desc_t desc = {0};
    desc.struct_size = sizeof(desc);
    snprintf(desc.iface, sizeof(desc.iface), "eth0");
    mqvpn_path_info_t info[MQVPN_MAX_PATHS];
    int n = -1;

    /* 1. just added */
    mqvpn_path_handle_t h = add_fake_path(c, &desc, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);
    ASSERT_EQ(mqvpn_client_get_paths(c, info, MQVPN_MAX_PATHS, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(info[0].handle, h);
    ASSERT_EQ(info[0].status, MQVPN_PATH_PENDING);
    ASSERT_STR_EQ(info[0].name, "eth0");

    /* 2. dropped, socket not yet released */
    ASSERT_EQ(mqvpn_client_on_platform_path_dropped(c, h, NULL), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_get_paths(c, info, MQVPN_MAX_PATHS, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(info[0].handle, h);
    ASSERT_EQ(info[0].status, MQVPN_PATH_CLOSED);
    ASSERT_STR_EQ(info[0].name, "eth0");

    /* 3. released */
    ASSERT_EQ(mqvpn_client_on_platform_path_released(c, h), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_get_paths(c, info, MQVPN_MAX_PATHS, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(info[0].handle, h);
    ASSERT_EQ(info[0].status, MQVPN_PATH_CLOSED);
    ASSERT_STR_EQ(info[0].name, "eth0");

    /* 4. same interface added again: the released slot is recycled */
    mqvpn_path_handle_t h2 = add_fake_path(c, &desc, NULL);
    ASSERT_NE(h2, (mqvpn_path_handle_t)-1);
    ASSERT_NE(h2, h);
    ASSERT_EQ(mqvpn_client_get_paths(c, info, MQVPN_MAX_PATHS, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(info[0].handle, h2);
    ASSERT_EQ(info[0].status, MQVPN_PATH_PENDING);
    ASSERT_STR_EQ(info[0].name, "eth0");

    /* 5. orderly removal */
    ASSERT_EQ(mqvpn_client_remove_path(c, h2), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_get_paths(c, info, MQVPN_MAX_PATHS, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(info[0].handle, h2);
    ASSERT_EQ(info[0].status, MQVPN_PATH_CLOSED);
    ASSERT_STR_EQ(info[0].name, "eth0");

    mqvpn_client_destroy(c);
}

TEST(get_path_stats_stride)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_desc_t desc = {0};
    desc.struct_size = sizeof(desc);
    snprintf(desc.iface, sizeof(desc.iface), "eth0");
    mqvpn_path_handle_t h0 = add_fake_path(c, &desc, NULL);
    snprintf(desc.iface, sizeof(desc.iface), "eth1");
    mqvpn_path_handle_t h1 = add_fake_path(c, &desc, NULL);
    ASSERT_NE(h0, (mqvpn_path_handle_t)-1);
    ASSERT_NE(h1, (mqvpn_path_handle_t)-1);

    mqvpn_path_info_t info[MQVPN_MAX_PATHS];
    int n = 0;
    ASSERT_EQ(mqvpn_client_get_paths(c, info, MQVPN_MAX_PATHS, &n), MQVPN_OK);
    ASSERT_EQ(n, 2);

    /* (a) natural stride; no xquic connection yet, so (e) stats are all zero */
    mqvpn_client_path_stats_t out[MQVPN_MAX_PATHS];
    memset(out, 0xAB, sizeof(out));
    int m = -1;
    ASSERT_EQ(mqvpn_client_get_path_stats(c, out, sizeof(out[0]), MQVPN_MAX_PATHS, &m),
              MQVPN_OK);
    ASSERT_EQ(m, 2);
    for (int i = 0; i < 2; i++) {
        ASSERT_EQ(out[i].struct_size, (uint32_t)sizeof(out[i]));
        ASSERT_EQ(out[i].handle, info[i].handle);
        ASSERT_EQ(out[i].stats.struct_size, (uint32_t)sizeof(out[i].stats));
        mqvpn_path_stats_t zero;
        memset(&zero, 0, sizeof(zero));
        ASSERT_EQ(memcmp((const uint8_t *)&out[i].stats + sizeof(uint32_t),
                         (const uint8_t *)&zero + sizeof(uint32_t),
                         sizeof(zero) - sizeof(uint32_t)),
                  0);
    }

    /* (b) caller's element is 16 bytes larger: the tail is not touched */
    enum { EXTRA = 16 };
    size_t big = sizeof(mqvpn_client_path_stats_t) + EXTRA;
    uint8_t *buf = malloc(big * 2);
    ASSERT_NOT_NULL(buf);
    memset(buf, 0xCD, big * 2);
    ASSERT_EQ(
        mqvpn_client_get_path_stats(c, (mqvpn_client_path_stats_t *)buf, big, 2, &m),
        MQVPN_OK);
    ASSERT_EQ(m, 2);
    for (int i = 0; i < 2; i++) {
        mqvpn_client_path_stats_t *e = (mqvpn_client_path_stats_t *)(buf + big * i);
        ASSERT_EQ(e->handle, info[i].handle);
        for (size_t k = sizeof(*e); k < big; k++)
            ASSERT_EQ(buf[big * i + k], 0xCD);
    }
    free(buf);

    /* (c) caller's element ends right after 8 bytes of stats: nothing past
     * the array is written and the second handle lands at the stride */
    size_t small = offsetof(mqvpn_client_path_stats_t, stats) + 8;
    buf = malloc(small * 2 + 8);
    ASSERT_NOT_NULL(buf);
    memset(buf, 0xEE, small * 2 + 8);
    ASSERT_EQ(
        mqvpn_client_get_path_stats(c, (mqvpn_client_path_stats_t *)buf, small, 2, &m),
        MQVPN_OK);
    ASSERT_EQ(m, 2);
    for (int i = 0; i < 2; i++) {
        mqvpn_client_path_stats_t e;
        memcpy(&e, buf + small * i,
               offsetof(mqvpn_client_path_stats_t, handle) + sizeof(e.handle));
        ASSERT_EQ(e.handle, info[i].handle);
    }
    for (size_t k = small * 2; k < small * 2 + 8; k++)
        ASSERT_EQ(buf[k], 0xEE);
    free(buf);

    /* (d) stride too small to hold the handle */
    ASSERT_EQ(mqvpn_client_get_path_stats(c, out,
                                          offsetof(mqvpn_client_path_stats_t, stats) - 1,
                                          MQVPN_MAX_PATHS, &m),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_client_get_path_stats(NULL, out, sizeof(out[0]), 2, &m),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_client_get_path_stats(c, NULL, sizeof(out[0]), 2, &m),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_client_get_path_stats(c, out, sizeof(out[0]), 2, NULL),
              MQVPN_ERR_INVALID_ARG);

    mqvpn_client_destroy(c);
}

TEST(client_remove_path)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);

    ASSERT_EQ(mqvpn_client_remove_path(c, h), MQVPN_OK);

    /* Remove nonexistent */
    ASSERT_EQ(mqvpn_client_remove_path(c, 999), MQVPN_ERR_INVALID_ARG);

    mqvpn_client_destroy(c);
}

TEST(client_add_path_max)
{
    mqvpn_client_t *c = make_test_client();
    /* Add MQVPN_MAX_PATHS paths */
    for (int i = 0; i < MQVPN_MAX_PATHS; i++) {
        mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
        ASSERT_NE(h, (mqvpn_path_handle_t)-1);
    }
    /* one more path should fail */
    ASSERT_EQ(add_fake_path(c, NULL, NULL), (mqvpn_path_handle_t)-1);

    mqvpn_client_destroy(c);
}

/* ── TUN control ── */

TEST(client_set_tun_active)
{
    mqvpn_client_t *c = make_test_client();
    ASSERT_EQ(mqvpn_client_set_tun_active(c, 1, 5), MQVPN_OK);

    /* Interest should reflect tun_readable */
    mqvpn_interest_t interest;
    mqvpn_client_get_interest(c, &interest);
    /* tun_readable = 1 since tun_active=1 and no backpressure */
    ASSERT_EQ(interest.tun_readable, 1);

    ASSERT_EQ(mqvpn_client_set_tun_active(c, 0, -1), MQVPN_OK);
    mqvpn_client_get_interest(c, &interest);
    ASSERT_EQ(interest.tun_readable, 0);

    mqvpn_client_destroy(c);
}

/* ── I/O feed null safety ── */

TEST(client_on_tun_packet_null)
{
    uint8_t pkt[] = {0x45, 0x00};
    ASSERT_EQ(mqvpn_client_on_tun_packet(NULL, pkt, 2), MQVPN_ERR_INVALID_ARG);
}

TEST(client_on_socket_recv_null)
{
    uint8_t pkt[] = {0x01};
    ASSERT_EQ(mqvpn_client_on_socket_recv(NULL, 1, pkt, 1, NULL, 0),
              MQVPN_ERR_INVALID_ARG);
}

TEST(on_tun_packet_no_connection)
{
    mqvpn_client_t *c = make_test_client();
    uint8_t ipv4_pkt[20];
    memset(ipv4_pkt, 0, sizeof(ipv4_pkt));
    ipv4_pkt[0] = 0x45;
    ASSERT_EQ(mqvpn_client_on_tun_packet(c, ipv4_pkt, 20), MQVPN_ERR_INVALID_ARG);
    mqvpn_client_destroy(c);
}

TEST(on_tun_packet_zero_length)
{
    mqvpn_client_t *c = make_test_client();
    uint8_t pkt[1] = {0x45};
    ASSERT_EQ(mqvpn_client_on_tun_packet(c, pkt, 0), MQVPN_ERR_INVALID_ARG);
    mqvpn_client_destroy(c);
}

TEST(on_tun_packet_null_pkt)
{
    mqvpn_client_t *c = make_test_client();
    ASSERT_EQ(mqvpn_client_on_tun_packet(c, NULL, 20), MQVPN_ERR_INVALID_ARG);
    mqvpn_client_destroy(c);
}

TEST(on_socket_recv_zero_length)
{
    mqvpn_client_t *c = make_test_client();
    uint8_t pkt[1] = {0};
    ASSERT_EQ(mqvpn_client_on_socket_recv(c, 1, pkt, 0, NULL, 0), MQVPN_ERR_INVALID_ARG);
    mqvpn_client_destroy(c);
}

TEST(on_socket_recv_too_large)
{
    mqvpn_client_t *c = make_test_client();
    uint8_t pkt[1] = {0};
    ASSERT_EQ(mqvpn_client_on_socket_recv(c, 1, pkt, 65537, NULL, 0),
              MQVPN_ERR_INVALID_ARG);
    mqvpn_client_destroy(c);
}

TEST(on_socket_recv_null_pkt)
{
    mqvpn_client_t *c = make_test_client();
    ASSERT_EQ(mqvpn_client_on_socket_recv(c, 1, NULL, 100, NULL, 0),
              MQVPN_ERR_INVALID_ARG);
    mqvpn_client_destroy(c);
}

/* ── Key generation ── */

TEST(generate_key)
{
    char buf[64];
    ASSERT_EQ(mqvpn_generate_key(buf, sizeof(buf)), MQVPN_OK);
    /* Should be 44 chars (base64 of 32 bytes) */
    ASSERT_EQ(strlen(buf), 44);

    /* Buffer too small */
    char small[10];
    ASSERT_EQ(mqvpn_generate_key(small, sizeof(small)), MQVPN_ERR_INVALID_ARG);

    /* NULL */
    ASSERT_EQ(mqvpn_generate_key(NULL, 64), MQVPN_ERR_INVALID_ARG);
}

/* ── drop_path preconditions ── */

TEST(drop_path_null_client)
{
    ASSERT_EQ(mqvpn_client_drop_path(NULL, 1), MQVPN_ERR_INVALID_ARG);
}

TEST(drop_path_invalid_handle)
{
    mqvpn_client_t *c = make_test_client();
    ASSERT_EQ(mqvpn_client_drop_path(c, 999), MQVPN_ERR_INVALID_ARG);
    mqvpn_client_destroy(c);
}

TEST(drop_path_sets_closed)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_desc_t desc = {0};
    desc.struct_size = sizeof(desc);
    snprintf(desc.iface, sizeof(desc.iface), "eth0");
    mqvpn_path_handle_t h = add_fake_path(c, &desc, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    ASSERT_EQ(mqvpn_client_drop_path(c, h), MQVPN_OK);

    /* Verify path is now CLOSED */
    mqvpn_path_info_t info[4];
    int n = 0;
    mqvpn_client_get_paths(c, info, 4, &n);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(info[0].status, MQVPN_PATH_CLOSED);

    mqvpn_client_destroy(c);
}

TEST(drop_path_double_drop)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_desc_t desc = {0};
    desc.struct_size = sizeof(desc);
    snprintf(desc.iface, sizeof(desc.iface), "eth0");
    mqvpn_path_handle_t h = add_fake_path(c, &desc, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    ASSERT_EQ(mqvpn_client_drop_path(c, h), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_drop_path(c, h), MQVPN_OK);

    mqvpn_path_info_t info[4];
    int n = 0;
    mqvpn_client_get_paths(c, info, 4, &n);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(info[0].status, MQVPN_PATH_CLOSED);

    mqvpn_client_destroy(c);
}

/* Internal accessor — used to verify the active-path fallback that
 * get_path_entry_for_send relies on when the current primary slot has been
 * dropped. */

TEST(first_active_handle_with_no_paths_is_minus_one)
{
    mqvpn_client_t *c = make_test_client();
    ASSERT_EQ(mqvpn_client_first_active_handle(c), (mqvpn_path_handle_t)-1);
    mqvpn_client_destroy(c);
}

TEST(first_active_handle_returns_only_path)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_desc_t d0 = {0};
    d0.struct_size = sizeof(d0);
    snprintf(d0.iface, sizeof(d0.iface), "eth0");
    mqvpn_path_handle_t h0 = add_fake_path(c, &d0, NULL);
    ASSERT_NE(h0, (mqvpn_path_handle_t)-1);
    ASSERT_EQ(mqvpn_client_first_active_handle(c), h0);
    mqvpn_client_destroy(c);
}

TEST(first_active_handle_skips_dropped_primary)
{
    mqvpn_client_t *c = make_test_client();

    /* Two healthy paths */
    mqvpn_path_desc_t d0 = {0};
    d0.struct_size = sizeof(d0);
    snprintf(d0.iface, sizeof(d0.iface), "eth0");
    mqvpn_path_handle_t h0 = add_fake_path(c, &d0, NULL);
    ASSERT_NE(h0, (mqvpn_path_handle_t)-1);

    mqvpn_path_desc_t d1 = {0};
    d1.struct_size = sizeof(d1);
    snprintf(d1.iface, sizeof(d1.iface), "wlan0");
    mqvpn_path_handle_t h1 = add_fake_path(c, &d1, NULL);
    ASSERT_NE(h1, (mqvpn_path_handle_t)-1);

    /* Sanity: before drop, slot 0 is the answer */
    ASSERT_EQ(mqvpn_client_first_active_handle(c), h0);

    /* Drop the primary — its transport detaches.  The fallback must skip
     * it and return the still-attached slot, NOT paths[0]. */
    ASSERT_EQ(mqvpn_client_drop_path(c, h0), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_first_active_handle(c), h1);

    mqvpn_client_destroy(c);
}

/* Internal helper — drives the state transition that client_activate_path()
 * applies when xqc_conn_create_path() fails synchronously.  Without this
 * the path stays in PENDING forever and tick_drive_retry_timer() never
 * picks it up (issue #4271 Bug 1, ysurac/mqvpn 86c275c).
 *
 * Returns 0 on success, -1 if handle is not found. */

TEST(activation_failure_first_retry_marks_create_wait)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    /* Sanity: freshly added paths are PENDING. */
    mqvpn_path_info_t info[2];
    int n = 0;
    mqvpn_client_get_paths(c, info, 2, &n);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(info[0].status, MQVPN_PATH_PENDING);

    /* Synthesise a synchronous activation failure. PR3: this transitions
     * the slot to PATH_LC_CREATE_WAIT (no validated experience yet),
     * which projects to public MQVPN_PATH_PENDING. recreate_after_us is
     * armed so tick_drive_retry_timer() will pick it up. */
    ASSERT_EQ(mqvpn_client_apply_path_activation_failure(c, h, 1000000), 0);

    mqvpn_client_get_paths(c, info, 2, &n);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(info[0].status, MQVPN_PATH_PENDING);

    mqvpn_client_destroy(c);
}

/* PR3 — pin the internal CREATE_WAIT lifecycle landing for synchronous
 * activation failure. The previous test already covers the public PENDING
 * projection; this one uses the internal getter so a future regression that
 * dropped to e.g. DEGRADED would be caught even though both project to
 * PENDING for CREATE_WAIT vs. DEGRADED for DEGRADED. (DEGRADED projects to
 * MQVPN_PATH_DEGRADED, so a future regression away from CREATE_WAIT would
 * actually surface in the public projection too — but pinning the internal
 * name guards against any other state transposition.) */

TEST(activation_failure_pins_create_wait_internal)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    int retries = -1;
    const char *name = mqvpn_client_test_get_path_state_name(c, h, &retries);
    ASSERT_NE(name, NULL);
    ASSERT_EQ(strcmp(name, "PENDING"), 0);
    ASSERT_EQ(retries, 0);

    ASSERT_EQ(mqvpn_client_apply_path_activation_failure(c, h, 1000000), 0);

    name = mqvpn_client_test_get_path_state_name(c, h, &retries);
    ASSERT_NE(name, NULL);
    ASSERT_EQ(strcmp(name, "CREATE_WAIT"), 0);
    ASSERT_EQ(retries, 1);

    mqvpn_client_destroy(c);
}

TEST(activation_failure_invalid_handle_returns_error)
{
    mqvpn_client_t *c = make_test_client();
    ASSERT_EQ(mqvpn_client_apply_path_activation_failure(c, 99999, 0), -1);
    mqvpn_client_destroy(c);
}

TEST(activation_failure_eventually_closes_path)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    /* Hammer the failure path until the retry budget is exhausted.  We
     * don't want the test to encode the exact PATH_RECREATE_MAX_RETRIES
     * value, so we call enough times to overshoot any reasonable cap. */
    mqvpn_path_info_t info[2];
    int n = 0;
    int closed = 0;
    for (int i = 0; i < 32; i++) {
        ASSERT_EQ(mqvpn_client_apply_path_activation_failure(c, h, 1000000), 0);
        mqvpn_client_get_paths(c, info, 2, &n);
        ASSERT_EQ(n, 1);
        if (info[0].status == MQVPN_PATH_CLOSED) {
            closed = 1;
            break;
        }
        /* PR3: pre-CLOSED retry slot is CREATE_WAIT (public PENDING),
         * not DEGRADED — there has been no validated experience yet. */
        ASSERT_EQ(info[0].status, MQVPN_PATH_PENDING);
    }
    if (!closed) {
        printf("FAIL\n    %s:%d: path never reached CLOSED after 32 failures\n", __FILE__,
               __LINE__);
        exit(1);
    }

    mqvpn_client_destroy(c);
}

/* PR4 — pin the PATH_EVENT_XQUIC_REMOVED VALIDATING -> CREATE_WAIT dispatch.
 * This is the path xquic takes when validation fails after we entered
 * VALIDATING. ACTIVE/STANDBY (validated) must instead go to DEGRADED;
 * VALIDATING (never validated) starts retry from CREATE_WAIT. */

TEST(cb_path_removed_validating_to_create_wait)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    /* Wrapper forces state=VALIDATING with xqc_path_id=42, retries=0,
     * then dispatches path_on_event(XQUIC_REMOVED). Expected landing: CREATE_WAIT
     * with recreate_retries=1 (no validated experience -> CREATE_WAIT,
     * not DEGRADED). */
    ASSERT_EQ(mqvpn_client_test_force_validating_then_remove(c, h, 42), 0);

    int retries = -1;
    const char *name = mqvpn_client_test_get_path_state_name(c, h, &retries);
    ASSERT_NE(name, NULL);
    ASSERT_EQ(strcmp(name, "CREATE_WAIT"), 0);
    ASSERT_EQ(retries, 1);

    mqvpn_client_destroy(c);
}

/* Primary-removal abandon regression pin — the primary path bootstraps as
 * xqc_path_id=0, xquic_path_live=1 (id 0 is the live initial QUIC path,
 * not an unset sentinel). Its removal must emit the xquic abandon
 * (PATH_ABANDON) exactly like a secondary's; the id-0 guard introduced by
 * the PR4 refactor (#116) skipped it and cost a ~95-115 s server-side
 * downlink blackout on primary loss (iOS PoC gate G-i3). */

TEST(remove_live_primary_emits_abandon)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    /* Fresh PENDING slot: no live xquic path -> no abandon. */
    ASSERT_EQ(mqvpn_client_test_abandon_due(c, h), 0);

    /* Seed the primary bootstrap shape: live path with xqc_path_id=0. */
    ASSERT_EQ(mqvpn_client_test_force_validating(c, h, 0), 0);
    ASSERT_EQ(mqvpn_client_test_abandon_due(c, h), 1);

    /* Secondary shape (non-zero id) keeps emitting too. */
    ASSERT_EQ(mqvpn_client_test_force_validating(c, h, 7), 0);
    ASSERT_EQ(mqvpn_client_test_abandon_due(c, h), 1);

    mqvpn_client_destroy(c);
}

/* ── Permanent path-create failure (xquic budget exhausted / OOM) ──
 *
 * When xqc_conn_create_path() returns -XQC_EMP_CREATE_PATH (652), retrying
 * within the same connection cannot succeed — XQC_MAX_PATHS_COUNT is
 * structural, and OOM in xqc_path_create's xqc_calloc is similarly
 * unrecoverable in-conn. The slot must transition straight to CLOSED
 * (no DEGRADED retry path) so the recovery timer / tick recovery loop
 * stop busy-looping on calls that will never succeed. */


TEST(path_create_permanent_failure_marks_closed_immediately)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    /* Slot is freshly added: status=PENDING, active=1. */
    mqvpn_path_info_t info[2];
    int n = 0;
    mqvpn_client_get_paths(c, info, 2, &n);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(info[0].status, MQVPN_PATH_PENDING);

    ASSERT_EQ(mqvpn_client_test_apply_path_create_permanent_failure(c, h), 0);

    /* MUST be CLOSED — not DEGRADED — so tick_drive_retry_timer doesn't
     * pick it up. */
    mqvpn_client_get_paths(c, info, 2, &n);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(info[0].status, MQVPN_PATH_CLOSED);

    mqvpn_client_destroy(c);
}

TEST(path_create_permanent_failure_emits_closed_event)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    g_path_event_count = 0;
    ASSERT_EQ(mqvpn_client_test_apply_path_create_permanent_failure(c, h), 0);

    /* path_event(handle, CLOSED) must fire so observers see lifecycle end. */
    ASSERT_EQ(g_path_event_count, 1);
    ASSERT_EQ(g_last_path_event_handle, h);
    ASSERT_EQ(g_last_path_event_status, MQVPN_PATH_CLOSED);

    mqvpn_client_destroy(c);
}

TEST(path_create_permanent_failure_invalid_handle_returns_error)
{
    mqvpn_client_t *c = make_test_client();
    ASSERT_EQ(mqvpn_client_test_apply_path_create_permanent_failure(c, 99999), -1);
    mqvpn_client_destroy(c);
}

/* The Beta1 trigger was a recovery loop calling client_activate_path once
 * per 3s tick on a slot whose budget had already exhausted. The fix keeps
 * the slot CLOSED so the loop can no longer pick it up.
 *
 * PR4 event-driven model: path_event fires on state TRANSITION (not per
 * invocation). A repeat call on an already-CLOSED slot is a no-op self-loop
 * — state stays CLOSED, no extra event fires. This is stronger than the
 * pre-PR4 "event per call" contract since duplicate events on a sticky
 * state were never useful signal for observers. */

TEST(path_create_permanent_failure_idempotent)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    g_path_event_count = 0;
    ASSERT_EQ(mqvpn_client_test_apply_path_create_permanent_failure(c, h), 0);
    /* First call: PENDING -> CLOSED_RECOVERABLE, fires one event. */
    ASSERT_EQ(g_path_event_count, 1);
    ASSERT_EQ(g_last_path_event_handle, h);
    ASSERT_EQ(g_last_path_event_status, MQVPN_PATH_CLOSED);

    /* Second call on already-CLOSED slot is a no-op (event-driven FSM
     * suppresses self-loop transitions). State stays CLOSED. */
    ASSERT_EQ(mqvpn_client_test_apply_path_create_permanent_failure(c, h), 0);
    ASSERT_EQ(g_path_event_count, 1);

    mqvpn_path_info_t info[2];
    int n = 0;
    mqvpn_client_get_paths(c, info, 2, &n);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(info[0].status, MQVPN_PATH_CLOSED);

    mqvpn_client_destroy(c);
}

/* ── path_event close-out semantics ──
 *
 * remove_path / drop_path transition a non-CLOSED slot to CLOSED. The
 * path_event callback must fire so observers (Android SDK / control-plane
 * API) see the handle's lifecycle terminate. Without this, a slot rolled
 * back from PENDING/DEGRADED leaves the observer with a dangling handle. */

TEST(remove_path_emits_closed_event_when_active)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_desc_t desc = {0};
    desc.struct_size = sizeof(desc);
    snprintf(desc.iface, sizeof(desc.iface), "eth0");
    mqvpn_path_handle_t h = add_fake_path(c, &desc, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    /* Reset counter to ignore any setup-side events from add_path. */
    g_path_event_count = 0;

    ASSERT_EQ(mqvpn_client_remove_path(c, h), MQVPN_OK);

    ASSERT_EQ(g_path_event_count, 1);
    ASSERT_EQ(g_last_path_event_handle, h);
    ASSERT_EQ(g_last_path_event_status, MQVPN_PATH_CLOSED);

    mqvpn_client_destroy(c);
}

TEST(remove_path_does_not_emit_when_already_closed)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_desc_t desc = {0};
    desc.struct_size = sizeof(desc);
    snprintf(desc.iface, sizeof(desc.iface), "eth0");
    mqvpn_path_handle_t h = add_fake_path(c, &desc, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    /* First remove transitions PENDING → CLOSED; event fires (verified
     * separately). */
    ASSERT_EQ(mqvpn_client_remove_path(c, h), MQVPN_OK);

    /* Second remove on already-CLOSED path must be a path_event no-op so
     * observers don't see redundant CLOSED events. */
    g_path_event_count = 0;
    ASSERT_EQ(mqvpn_client_remove_path(c, h), MQVPN_OK);
    ASSERT_EQ(g_path_event_count, 0);

    mqvpn_client_destroy(c);
}

TEST(drop_path_emits_closed_event_when_active)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_desc_t desc = {0};
    desc.struct_size = sizeof(desc);
    snprintf(desc.iface, sizeof(desc.iface), "eth0");
    mqvpn_path_handle_t h = add_fake_path(c, &desc, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    g_path_event_count = 0;

    ASSERT_EQ(mqvpn_client_drop_path(c, h), MQVPN_OK);

    ASSERT_EQ(g_path_event_count, 1);
    ASSERT_EQ(g_last_path_event_handle, h);
    ASSERT_EQ(g_last_path_event_status, MQVPN_PATH_CLOSED);

    mqvpn_client_destroy(c);
}

TEST(drop_path_does_not_emit_when_already_closed)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_desc_t desc = {0};
    desc.struct_size = sizeof(desc);
    snprintf(desc.iface, sizeof(desc.iface), "eth0");
    mqvpn_path_handle_t h = add_fake_path(c, &desc, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    ASSERT_EQ(mqvpn_client_drop_path(c, h), MQVPN_OK);

    g_path_event_count = 0;
    ASSERT_EQ(mqvpn_client_drop_path(c, h), MQVPN_OK);
    ASSERT_EQ(g_path_event_count, 0);

    mqvpn_client_destroy(c);
}

/* Reproduce the netmon_try_readd_removed_path rollback flow at unit level: a
 * synchronously-failed activation transitions the slot PENDING → CREATE_WAIT
 * (PR3 — was DEGRADED in PR2; both project to public PENDING/PENDING-vs-
 * DEGRADED respectively), firing path_event with the new public status,
 * and the platform's subsequent rollback via remove_path must close it
 * out with path_event(CLOSED). Without the close-out emission, observers
 * (Android SDK / control-plane) would see the handle stuck forever, since
 * the next re-add allocates a fresh next_path_handle++. */
TEST(rollback_after_activation_failure_emits_event_then_closed)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_desc_t desc = {0};
    desc.struct_size = sizeof(desc);
    snprintf(desc.iface, sizeof(desc.iface), "eth0");
    mqvpn_path_handle_t h = add_fake_path(c, &desc, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    /* Reset counter to ignore any setup-side events. */
    g_path_event_count = 0;

    /* Step 1: synchronous activation failure transitions PENDING → CREATE_WAIT
     * (public PENDING). path_event still fires unconditionally. */
    ASSERT_EQ(mqvpn_client_apply_path_activation_failure(c, h, 1000000), 0);
    ASSERT_EQ(g_path_event_count, 1);
    ASSERT_EQ(g_last_path_event_handle, h);
    ASSERT_EQ(g_last_path_event_status, MQVPN_PATH_PENDING);

    /* Step 2: platform rolls back by calling remove_path on the CREATE_WAIT
     * slot. This must emit the close-out event. */
    ASSERT_EQ(mqvpn_client_remove_path(c, h), MQVPN_OK);
    ASSERT_EQ(g_path_event_count, 2);
    ASSERT_EQ(g_last_path_event_handle, h);
    ASSERT_EQ(g_last_path_event_status, MQVPN_PATH_CLOSED);

    mqvpn_client_destroy(c);
}

/* ── Primary-path rotation (issue #46) + OMR write-socket fallback ──
 *
 * Locks in the composite semantic for the unknown-path_id fallback inside
 * get_path_entry_for_send — the slot resolver shared by cb_write_socket_ex
 * and cb_write_mmsg_ex — driven here through the hidden
 * mqvpn_client_test_get_send_handle_for_path hook rather than through xquic:
 *   1. Prefer the rotated primary (issue #46) so a non-paths[0] primary
 *      actually receives handshake bytes.
 *   2. Fall back to the first active slot (OMR backport) when the primary
 *      was dropped mid-session — never send through a detached transport.
 *
 * Without test 1, a future refactor could collapse the fallback back
 * into `first_active_idx` alone and silently regress issue #46. Without
 * test 2, the same refactor in the opposite direction would re-introduce
 * the dropped-primary EBADF bug. Test 3 pins the rotation helper.
 *
 * cb_write_socket — the no-path_id callback, which carries its own copy of
 * the same preference — is NOT pinned here, or anywhere: xquic selects
 * write_socket only when transport_cbs.write_socket_ex is NULL
 * (xqc_conn.c, xqc_send_packet_with_pn), and init_xquic_engine always
 * registers write_socket_ex, so no client configuration reaches that branch.
 * Mutation-checked: abort() at the top of cb_write_socket leaves the whole
 * suite green, multipath on or off. */


TEST(get_send_handle_prefers_rotated_primary_when_active)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_desc_t d0 = {0};
    d0.struct_size = sizeof(d0);
    snprintf(d0.iface, sizeof(d0.iface), "eth0");
    mqvpn_path_handle_t h0 = add_fake_path(c, &d0, NULL);
    ASSERT_NE(h0, (mqvpn_path_handle_t)-1);

    mqvpn_path_desc_t d1 = {0};
    d1.struct_size = sizeof(d1);
    snprintf(d1.iface, sizeof(d1.iface), "wlan0");
    mqvpn_path_handle_t h1 = add_fake_path(c, &d1, NULL);
    ASSERT_NE(h1, (mqvpn_path_handle_t)-1);

    /* Rotate primary to slot 1 — both slots are active. The fallback
     * MUST honour the rotation and resolve slot 1, not paths[0]. */
    ASSERT_EQ(mqvpn_client_test_set_primary_path_idx(c, 1), 0);

    /* xqc_path_id 99999 is unknown → triggers the fallback. */
    ASSERT_EQ(mqvpn_client_test_get_send_handle_for_path(c, 99999), h1);

    mqvpn_client_destroy(c);
}

TEST(get_send_handle_falls_back_to_first_active_when_primary_dropped)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_desc_t d0 = {0};
    d0.struct_size = sizeof(d0);
    snprintf(d0.iface, sizeof(d0.iface), "eth0");
    mqvpn_path_handle_t h0 = add_fake_path(c, &d0, NULL);
    ASSERT_NE(h0, (mqvpn_path_handle_t)-1);

    mqvpn_path_desc_t d1 = {0};
    d1.struct_size = sizeof(d1);
    snprintf(d1.iface, sizeof(d1.iface), "wlan0");
    mqvpn_path_handle_t h1 = add_fake_path(c, &d1, NULL);
    ASSERT_NE(h1, (mqvpn_path_handle_t)-1);

    /* primary_path_idx=0 (default). Drop the primary slot — its transport
     * detaches, but the slot stays in the table until the platform reports
     * it released. The fallback must skip to slot 1 instead of handing back
     * the dead primary's slot. */
    ASSERT_EQ(mqvpn_client_test_set_primary_path_idx(c, 0), 0);
    ASSERT_EQ(mqvpn_client_drop_path(c, h0), MQVPN_OK);

    ASSERT_EQ(mqvpn_client_test_get_send_handle_for_path(c, 99999), h1);

    mqvpn_client_destroy(c);
}

/* ── Backup paths (MQVPN_PATH_FLAG_BACKUP) ──
 *
 * Which paths run STANDBY under the failover scheduler, through the hidden
 * mqvpn_client_test_path_is_backup hook. `bootstrap` = the path the
 * connection starts on (xquic path id 0). */

extern int mqvpn_client_test_path_is_backup(mqvpn_client_t *c, mqvpn_path_handle_t h,
                                            int bootstrap);

static mqvpn_client_t *
make_sched_test_client(mqvpn_scheduler_t sched)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "1.2.3.4", 443);
    mqvpn_config_set_scheduler(cfg, sched);
    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = dummy_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;
    cbs.state_changed = mock_state_changed;
    cbs.path_event = mock_path_event;
    mqvpn_client_t *c = mqvpn_client_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    return c;
}

static mqvpn_path_handle_t
add_flagged_path(mqvpn_client_t *c, const char *iface, uint32_t flags)
{
    mqvpn_path_desc_t d = {0};
    d.struct_size = sizeof(d);
    snprintf(d.iface, sizeof(d.iface), "%s", iface);
    d.flags = flags;
    return add_fake_path(c, &d, NULL);
}

TEST(failover_backup_flag_decides_standby)
{
    mqvpn_client_t *c = make_sched_test_client(MQVPN_SCHED_FAILOVER);
    mqvpn_path_handle_t h0 = add_flagged_path(c, "eth0", 0);
    mqvpn_path_handle_t h1 = add_flagged_path(c, "wwan0", MQVPN_PATH_FLAG_BACKUP);
    mqvpn_path_handle_t h2 = add_flagged_path(c, "eth1", 0);
    ASSERT_NE(h0, (mqvpn_path_handle_t)-1);
    ASSERT_NE(h1, (mqvpn_path_handle_t)-1);
    ASSERT_NE(h2, (mqvpn_path_handle_t)-1);

    ASSERT_EQ(mqvpn_client_test_path_is_backup(c, h0, 1), 0);
    ASSERT_EQ(mqvpn_client_test_path_is_backup(c, h1, 0), 1);
    /* A second primary is AVAILABLE, not STANDBY, though it is added later. */
    ASSERT_EQ(mqvpn_client_test_path_is_backup(c, h2, 0), 0);
    /* The connection started on the backup path: it is still a backup. */
    ASSERT_EQ(mqvpn_client_test_path_is_backup(c, h1, 1), 1);
    mqvpn_client_destroy(c);
}

/* Under failover only the flag decides: an unflagged path added before the
 * first flagged one stays a primary (it was AVAILABLE when it was created). */
TEST(failover_unflagged_paths_are_primaries)
{
    mqvpn_client_t *c = make_sched_test_client(MQVPN_SCHED_FAILOVER);
    mqvpn_path_handle_t h0 = add_flagged_path(c, "wlan0", 0);
    mqvpn_path_handle_t h1 = add_flagged_path(c, "eth0", 0);
    ASSERT_EQ(mqvpn_client_test_path_is_backup(c, h0, 1), 0);
    ASSERT_EQ(mqvpn_client_test_path_is_backup(c, h1, 0), 0);
    mqvpn_path_handle_t h2 = add_flagged_path(c, "wwan0", MQVPN_PATH_FLAG_BACKUP);
    ASSERT_EQ(mqvpn_client_test_path_is_backup(c, h1, 0), 0);
    ASSERT_EQ(mqvpn_client_test_path_is_backup(c, h2, 0), 1);
    mqvpn_client_destroy(c);
}

/* backup_fec without the flag: every path but the bootstrap one, as before. */
TEST(backup_fec_without_flag_backs_up_on_secondaries)
{
    mqvpn_client_t *c = make_sched_test_client(MQVPN_SCHED_BACKUP_FEC);
    mqvpn_path_handle_t h0 = add_flagged_path(c, "eth0", 0);
    mqvpn_path_handle_t h1 = add_flagged_path(c, "wwan0", 0);
    ASSERT_EQ(mqvpn_client_test_path_is_backup(c, h0, 1), 0);
    ASSERT_EQ(mqvpn_client_test_path_is_backup(c, h1, 0), 1);
    mqvpn_client_destroy(c);
}

TEST(backup_flag_has_no_effect_with_wlb)
{
    mqvpn_client_t *c = make_sched_test_client(MQVPN_SCHED_WLB);
    mqvpn_path_handle_t h0 = add_flagged_path(c, "eth0", 0);
    mqvpn_path_handle_t h1 = add_flagged_path(c, "wwan0", MQVPN_PATH_FLAG_BACKUP);
    ASSERT_EQ(mqvpn_client_test_path_is_backup(c, h0, 1), 0);
    ASSERT_EQ(mqvpn_client_test_path_is_backup(c, h1, 0), 0);
    mqvpn_client_destroy(c);
}

/* A primary dropped and added again while the backup is gone too comes
 * back AVAILABLE: the flag, once used, decides, not the order. */
TEST(failover_readded_primary_is_not_backup)
{
    mqvpn_client_t *c = make_sched_test_client(MQVPN_SCHED_FAILOVER);
    mqvpn_path_handle_t h0 = add_flagged_path(c, "eth0", 0);
    mqvpn_path_handle_t h1 = add_flagged_path(c, "wwan0", MQVPN_PATH_FLAG_BACKUP);
    ASSERT_EQ(mqvpn_client_remove_path(c, h0), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_remove_path(c, h1), MQVPN_OK);
    mqvpn_path_handle_t h2 = add_flagged_path(c, "eth0", 0);
    ASSERT_NE(h2, (mqvpn_path_handle_t)-1);
    ASSERT_EQ(mqvpn_client_test_path_is_backup(c, h2, 0), 0);
    mqvpn_client_destroy(c);
}

TEST(client_next_primary_idx_skips_closed_and_inactive)
{
    mqvpn_client_t *c = make_test_client();

    /* 3 paths. We will mark slot 0 CLOSED (via remove_path) and slot 1
     * inactive (via drop_path; its `active` flag clears). Slot 2 stays
     * healthy. Rotation from slot 0 must skip both unreachable slots
     * and land on slot 2. */
    mqvpn_path_desc_t d0 = {0};
    d0.struct_size = sizeof(d0);
    snprintf(d0.iface, sizeof(d0.iface), "eth0");
    mqvpn_path_handle_t h0 = add_fake_path(c, &d0, NULL);
    ASSERT_NE(h0, (mqvpn_path_handle_t)-1);

    mqvpn_path_desc_t d1 = {0};
    d1.struct_size = sizeof(d1);
    snprintf(d1.iface, sizeof(d1.iface), "wlan0");
    mqvpn_path_handle_t h1 = add_fake_path(c, &d1, NULL);
    ASSERT_NE(h1, (mqvpn_path_handle_t)-1);

    mqvpn_path_desc_t d2 = {0};
    d2.struct_size = sizeof(d2);
    snprintf(d2.iface, sizeof(d2.iface), "usb0");
    mqvpn_path_handle_t h2 = add_fake_path(c, &d2, NULL);
    ASSERT_NE(h2, (mqvpn_path_handle_t)-1);

    /* remove_path → status=CLOSED + active=0 (predicate excludes BOTH). */
    ASSERT_EQ(mqvpn_client_remove_path(c, h0), MQVPN_OK);
    /* drop_path → status=CLOSED + active=0 too; equivalent for rotation. */
    ASSERT_EQ(mqvpn_client_drop_path(c, h1), MQVPN_OK);

    /* Sanity: from slot 2, rotation wraps full circle and only slot 2
     * itself qualifies — but the helper looks at OTHER slots first. With
     * slots 0,1 unreachable it returns from_idx (=2) per the fail-safe. */
    ASSERT_EQ(mqvpn_client_test_next_primary_idx(c, 2), 2);

    /* From slot 0, walks 1 → 2 → finds 2 active. */
    ASSERT_EQ(mqvpn_client_test_next_primary_idx(c, 0), 2);

    /* From slot 1, walks 2 → finds 2 active. */
    ASSERT_EQ(mqvpn_client_test_next_primary_idx(c, 1), 2);

    mqvpn_client_destroy(c);
}

/* ── Handshake stall watchdog ──
 *
 * If the QUIC handshake doesn't progress past CONNECTING within
 * HANDSHAKE_STALL_TIMEOUT_MS (10s), the watchdog forces close → reconnect →
 * primary_path_idx rotates (issue #46 mechanism), so a dead first-listed path
 * recovers in ~15s instead of waiting 120s for xquic's idle_time_out. */


#define STALL_THRESHOLD_US ((uint64_t)5 * 1000 * 1000)

TEST(handshake_stall_not_triggered_when_idle)
{
    mqvpn_client_t *c = make_test_client();
    /* IDLE: no handshake in progress, started_us=0 */
    ASSERT_EQ(mqvpn_client_test_handshake_stalled(c, STALL_THRESHOLD_US * 10), 0);
    mqvpn_client_destroy(c);
}

TEST(handshake_stall_not_triggered_within_threshold)
{
    mqvpn_client_t *c = make_test_client();
    ASSERT_EQ(mqvpn_client_test_force_state(c, MQVPN_STATE_CONNECTING), 0);

    uint64_t started = 1000000; /* arbitrary, deterministic */
    ASSERT_EQ(mqvpn_client_test_set_handshake_started_us(c, started), 0);

    /* now = started + 4s : below 5s threshold */
    uint64_t now = started + 4 * 1000000;
    ASSERT_EQ(mqvpn_client_test_handshake_stalled(c, now), 0);

    mqvpn_client_destroy(c);
}

TEST(handshake_stall_triggered_after_threshold)
{
    mqvpn_client_t *c = make_test_client();
    ASSERT_EQ(mqvpn_client_test_force_state(c, MQVPN_STATE_CONNECTING), 0);

    uint64_t started = 1000000;
    ASSERT_EQ(mqvpn_client_test_set_handshake_started_us(c, started), 0);

    /* now = started + 6s : exceeds 5s threshold */
    uint64_t now = started + 6 * 1000000;
    ASSERT_EQ(mqvpn_client_test_handshake_stalled(c, now), 1);

    mqvpn_client_destroy(c);
}

TEST(handshake_stall_only_in_connecting_state)
{
    mqvpn_client_t *c = make_test_client();

    /* Walk through valid transitions to AUTHENTICATING and verify the
     * watchdog does NOT fire there — AUTHENTICATING means the QUIC handshake
     * already succeeded; subsequent stalls are a different failure mode and
     * out of scope for this watchdog. */
    ASSERT_EQ(mqvpn_client_test_force_state(c, MQVPN_STATE_CONNECTING), 0);
    ASSERT_EQ(mqvpn_client_test_force_state(c, MQVPN_STATE_AUTHENTICATING), 0);

    uint64_t now = 1000000 + 30 * 1000000;
    /* Even with a (stale) started_us deeply in the past, AUTHENTICATING
     * must not be flagged as stalled. */
    ASSERT_EQ(mqvpn_client_test_set_handshake_started_us(c, 1000000), 0);
    ASSERT_EQ(mqvpn_client_test_handshake_stalled(c, now), 0);

    mqvpn_client_destroy(c);
}

TEST(client_set_state_to_connecting_records_handshake_start)
{
    mqvpn_client_t *c = make_test_client();
    ASSERT_EQ(mqvpn_client_test_get_handshake_started_us(c), 0u);

    ASSERT_EQ(mqvpn_client_test_force_state(c, MQVPN_STATE_CONNECTING), 0);
    /* Real clock used (no clock_fn injected on test client) — we can only
     * assert non-zero, not a specific value. */
    ASSERT_NE(mqvpn_client_test_get_handshake_started_us(c), 0u);

    mqvpn_client_destroy(c);
}

TEST(client_set_state_leaving_connecting_clears_handshake_start)
{
    mqvpn_client_t *c = make_test_client();

    ASSERT_EQ(mqvpn_client_test_force_state(c, MQVPN_STATE_CONNECTING), 0);
    ASSERT_NE(mqvpn_client_test_get_handshake_started_us(c), 0u);

    /* AUTHENTICATING means handshake succeeded — clear the watchdog. */
    ASSERT_EQ(mqvpn_client_test_force_state(c, MQVPN_STATE_AUTHENTICATING), 0);
    ASSERT_EQ(mqvpn_client_test_get_handshake_started_us(c), 0u);

    mqvpn_client_destroy(c);
}

/* ── CONNECT-IP failure classification (wrong-PSK fast-fail) ──
 *
 * cli_classify_status maps a non-200 CONNECT-IP :status to a pre-establishment
 * failure reason: 401/403 -> AUTH (RFC 9110 §15.5.2 / §15.5.4), everything
 * else (incl. 0 = no headers seen) -> PROTOCOL. Pure function, no live
 * connection needed. */


TEST(classify_status_401_is_auth)
{
    ASSERT_EQ(mqvpn_client_test_classify_status(401), MQVPN_ERR_AUTH);
}

TEST(classify_status_403_is_auth)
{
    ASSERT_EQ(mqvpn_client_test_classify_status(403), MQVPN_ERR_AUTH);
}

TEST(classify_status_404_is_protocol)
{
    ASSERT_EQ(mqvpn_client_test_classify_status(404), MQVPN_ERR_PROTOCOL);
}

TEST(classify_status_500_is_protocol)
{
    ASSERT_EQ(mqvpn_client_test_classify_status(500), MQVPN_ERR_PROTOCOL);
}

TEST(classify_status_zero_is_protocol)
{
    /* status 0 = no :status header observed (e.g. malformed / stream reset
     * before headers) — treated as PROTOCOL. */
    ASSERT_EQ(mqvpn_client_test_classify_status(0), MQVPN_ERR_PROTOCOL);
}

/* ── mqvpn_config_set_cert_verifier (platform-owned chain decision) ── */

static int
dummy_verifier(const uint8_t *const certs[], const size_t cert_len[], size_t n_certs,
               const char *hostname, void *ctx)
{
    (void)certs;
    (void)cert_len;
    (void)n_certs;
    (void)hostname;
    (void)ctx;
    return 0;
}

TEST(config_set_cert_verifier)
{
    ASSERT_EQ(mqvpn_config_set_cert_verifier(NULL, dummy_verifier, NULL),
              MQVPN_ERR_INVALID_ARG);

    mqvpn_config_t *cfg = mqvpn_config_new();
    ASSERT_EQ(cfg->cert_verify_fn == NULL, 1); /* default: library-side verification */

    int token;
    ASSERT_EQ(mqvpn_config_set_cert_verifier(cfg, dummy_verifier, &token), MQVPN_OK);
    ASSERT_EQ(cfg->cert_verify_fn == dummy_verifier, 1);
    ASSERT_EQ(cfg->cert_verify_ctx == &token, 1);

    /* NULL fn clears the verifier and never leaves a dangling ctx behind it,
     * whatever the caller passed as ctx */
    ASSERT_EQ(mqvpn_config_set_cert_verifier(cfg, NULL, &token), MQVPN_OK);
    ASSERT_EQ(cfg->cert_verify_fn == NULL, 1);
    ASSERT_EQ(cfg->cert_verify_ctx == NULL, 1);
    mqvpn_config_free(cfg);
}

/* insecure=1 disables certificate verification entirely (xquic never calls
 * cert_verify_cb under ALLOW_SELF_SIGNED), so a configured verifier is dead.
 * Say so at client creation — config is final there and it must not repeat
 * per reconnect. */
static int g_insecure_warn_count = 0;

static void
insecure_warn_log(mqvpn_log_level_t level, const char *msg, void *u)
{
    (void)u;
    if (level == MQVPN_LOG_WARN && strstr(msg, "insecure") != NULL &&
        strstr(msg, "verifier") != NULL)
        g_insecure_warn_count++;
}

static mqvpn_client_t *
make_client_insecure_verifier(int insecure, int with_verifier)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "1.2.3.4", 443);
    mqvpn_config_set_insecure(cfg, insecure);
    if (with_verifier) mqvpn_config_set_cert_verifier(cfg, dummy_verifier, NULL);

    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = dummy_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;
    cbs.log = insecure_warn_log;

    g_insecure_warn_count = 0;
    mqvpn_client_t *c = mqvpn_client_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    return c;
}

TEST(client_new_warns_when_insecure_overrides_verifier)
{
    mqvpn_client_t *c = make_client_insecure_verifier(1, 1);
    ASSERT_EQ(c != NULL, 1);
    ASSERT_EQ(g_insecure_warn_count, 1);
    mqvpn_client_destroy(c);

    /* controls: either setting alone is silent */
    c = make_client_insecure_verifier(1, 0);
    ASSERT_EQ(g_insecure_warn_count, 0);
    mqvpn_client_destroy(c);
    c = make_client_insecure_verifier(0, 1);
    ASSERT_EQ(g_insecure_warn_count, 0);
    mqvpn_client_destroy(c);
}

/* ── Callback-ordering once-flag (tunnel_notified latch) ──
 *
 * Two callbacks can witness a pre-establishment failure (non-200 headers vs
 * tunnel-stream RST), and cb_h3_conn_close follows both. The per-conn
 * tunnel_notified latch must guarantee exactly ONE tunnel_closed per failed
 * conn, and cb_h3_conn_close's CLOSED notification must be skipped when the
 * latch is set — but still fire for an un-latched (genuine
 * post-establishment) close. Driven through the real
 * cli_signal_connect_fail / cli_notify_conn_closed via test hooks, on a bare
 * conn attached by mqvpn_client_test_conn_alloc. */


static int g_tunnel_closed_count = 0;
static mqvpn_error_t g_last_tunnel_closed_reason;

static void
mock_tunnel_closed(mqvpn_error_t reason, void *u)
{
    (void)u;
    g_tunnel_closed_count++;
    g_last_tunnel_closed_reason = reason;
}

/* "CONNECT-IP request failed" is the marker scripts/ci_e2e/test_multiclient.sh
 * waits for; count it so its once-per-conn contract is pinned here. */
static int g_connect_fail_marker_count = 0;

static void
connect_fail_marker_log(mqvpn_log_level_t level, const char *msg, void *u)
{
    (void)u;
    if (level == MQVPN_LOG_WARN && strstr(msg, "CONNECT-IP request failed") != NULL)
        g_connect_fail_marker_count++;
}

/* Helper: make_test_client + counting tunnel_closed callback. */
static mqvpn_client_t *
make_test_client_with_closed_cb(void)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "1.2.3.4", 443);

    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = dummy_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;
    cbs.tunnel_closed = mock_tunnel_closed;
    cbs.log = connect_fail_marker_log;

    mqvpn_client_t *c = mqvpn_client_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    g_tunnel_closed_count = 0;
    g_connect_fail_marker_count = 0;
    return c;
}

TEST(connect_fail_signals_tunnel_closed_exactly_once)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_notified(c), 0);

    /* First witness (e.g. 403 headers) fires the callback and latches. */
    ASSERT_EQ(mqvpn_client_test_signal_connect_fail(c, MQVPN_ERR_AUTH, 403), 0);
    ASSERT_EQ(g_tunnel_closed_count, 1);
    ASSERT_EQ(g_last_tunnel_closed_reason, MQVPN_ERR_AUTH);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_notified(c), 1);

    /* Second witness (e.g. the stream RST that follows the 403) must be a
     * no-op: still exactly one callback, first reason preserved. */
    ASSERT_EQ(mqvpn_client_test_signal_connect_fail(c, MQVPN_ERR_PROTOCOL, 0), 0);
    ASSERT_EQ(g_tunnel_closed_count, 1);
    ASSERT_EQ(g_last_tunnel_closed_reason, MQVPN_ERR_AUTH);
    /* The e2e marker printed exactly once for the two CONNECT-IP witnesses. */
    ASSERT_EQ(g_connect_fail_marker_count, 1);

    /* TLS rejection (cb_cert_verify → cli_signal_connect_fail): the platform
     * still gets tunnel_closed(TLS) once, but no CONNECT-IP request was ever
     * sent, so the marker must stay silent. Fresh conn: the gate above is
     * latched. Both assertions matter — with the suppression missing the gate
     * alone would still pass the count check. */
    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);
    g_tunnel_closed_count = 0;
    g_connect_fail_marker_count = 0;
    ASSERT_EQ(mqvpn_client_test_signal_connect_fail(c, MQVPN_ERR_TLS, 0), 0);
    ASSERT_EQ(g_tunnel_closed_count, 1);
    ASSERT_EQ(g_last_tunnel_closed_reason, MQVPN_ERR_TLS);
    ASSERT_EQ(g_connect_fail_marker_count, 0);

    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

TEST(conn_close_skips_closed_after_connect_fail)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);

    /* Pre-establishment failure latches and fires once... */
    ASSERT_EQ(mqvpn_client_test_signal_connect_fail(c, MQVPN_ERR_AUTH, 403), 0);
    ASSERT_EQ(g_tunnel_closed_count, 1);

    /* ...then cb_h3_conn_close's notify gate must NOT add a second
     * (CLOSED) callback for the same conn. */
    ASSERT_EQ(mqvpn_client_test_notify_conn_closed(c), 0);
    ASSERT_EQ(g_tunnel_closed_count, 1);
    ASSERT_EQ(g_last_tunnel_closed_reason, MQVPN_ERR_AUTH);

    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

TEST(conn_close_fires_closed_when_not_latched)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);

    /* Genuine post-establishment drop: no pre-establishment failure fired,
     * so the conn-close notify must deliver exactly one CLOSED. */
    ASSERT_EQ(mqvpn_client_test_notify_conn_closed(c), 0);
    ASSERT_EQ(g_tunnel_closed_count, 1);
    ASSERT_EQ(g_last_tunnel_closed_reason, MQVPN_ERR_CLOSED);

    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

/* ── CONNECT-IP :status scan hardening + close classification (v0.13.0
 *    pre-release review findings) ──
 *
 * The scan must pick exactly one FINAL (>=200) :status per conn: a
 * duplicate :status pseudo-header is server-controlled input and must not
 * reach cli_signal_connect_fail's !tunnel_ok invariant; RFC 9110 §15.2.1
 * interim (1xx) responses are not final and must not be classified as
 * failures. A locally initiated shutdown must keep reporting
 * MQVPN_ERR_CLOSED, not a spurious PROTOCOL connect-fail. */


/* All-":status" convenience wrapper over the (name, value) scan hook. */
static int
scan_status_headers(mqvpn_client_t *c, const char **values, int n)
{
    const char *names[8];
    for (int i = 0; i < n && i < 8; i++)
        names[i] = ":status";
    return mqvpn_client_test_scan_headers(c, names, values, n);
}

TEST(headers_duplicate_status_first_final_wins)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);

    /* One header section carrying ":status: 200" then a duplicate non-200:
     * the first final status wins; the duplicate must neither fire
     * tunnel_closed nor (Debug builds) trip the connect-fail assert. */
    const char *vals[] = {"200", "403"};
    ASSERT_EQ(scan_status_headers(c, vals, 2), 0);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_ok(c), 1);
    ASSERT_EQ(g_tunnel_closed_count, 0);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_notified(c), 0);

    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

TEST(headers_status_after_failure_latch_ignored)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);

    /* First final status 403 decides the conn; a trailing duplicate "200"
     * must not resurrect tunnel_ok on a conn already latched failed. */
    const char *vals[] = {"403", "200"};
    ASSERT_EQ(scan_status_headers(c, vals, 2), 0);
    ASSERT_EQ(g_tunnel_closed_count, 1);
    ASSERT_EQ(g_last_tunnel_closed_reason, MQVPN_ERR_AUTH);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_ok(c), 0);

    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

TEST(headers_status_across_sections_first_wins)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);

    /* A later header section (e.g. trailers) carrying a non-200 :status
     * after the tunnel is up must be ignored, not classified as failure. */
    const char *ok[] = {"200"};
    const char *late[] = {"403"};
    ASSERT_EQ(scan_status_headers(c, ok, 1), 0);
    ASSERT_EQ(scan_status_headers(c, late, 1), 0);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_ok(c), 1);
    ASSERT_EQ(g_tunnel_closed_count, 0);

    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

TEST(headers_interim_1xx_not_a_failure)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);

    /* RFC 9110 §15.2.1: interim responses may precede the final one and a
     * client MUST be able to parse them; they are not a terminal status. */
    const char *interim[] = {"103"};
    ASSERT_EQ(scan_status_headers(c, interim, 1), 0);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_ok(c), 0);
    ASSERT_EQ(g_tunnel_closed_count, 0);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_notified(c), 0);

    /* The final 200 that follows must still establish the tunnel. */
    const char *final_ok[] = {"200"};
    ASSERT_EQ(scan_status_headers(c, final_ok, 1), 0);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_ok(c), 1);
    ASSERT_EQ(g_tunnel_closed_count, 0);

    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

TEST(headers_malformed_status_length_latches_failure)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);

    /* A :status whose value is not exactly 3 digits is malformed; it must
     * latch a PROTOCOL failure, not be skipped so that a later duplicate
     * "200" establishes the tunnel. */
    const char *vals[] = {"2000", "200"};
    ASSERT_EQ(scan_status_headers(c, vals, 2), 0);
    ASSERT_EQ(g_tunnel_closed_count, 1);
    ASSERT_EQ(g_last_tunnel_closed_reason, MQVPN_ERR_PROTOCOL);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_ok(c), 0);

    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

TEST(reorder_echo_ignored_outside_deciding_200_section)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);

    /* §19.2: the server echoes mqvpn-reorder in its 200 response only. An
     * echo smuggled into an interim response, followed by a 200 WITHOUT the
     * echo, must not enable TX stamping. */
    const char *n1[] = {":status", "mqvpn-reorder"};
    const char *v1[] = {"103", "v2"};
    ASSERT_EQ(mqvpn_client_test_scan_headers(c, n1, v1, 2), 0);
    ASSERT_EQ(mqvpn_client_test_conn_peer_reorder(c), 0);

    const char *n2[] = {":status"};
    const char *v2[] = {"200"};
    ASSERT_EQ(mqvpn_client_test_scan_headers(c, n2, v2, 1), 0);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_ok(c), 1);
    ASSERT_EQ(mqvpn_client_test_conn_peer_reorder(c), 0);

    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

TEST(reorder_echo_in_deciding_200_section_sets_flag)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);

    /* Happy path pin: echo in the same section as the deciding 200 (order
     * independent — echo may precede :status). */
    const char *n1[] = {"mqvpn-reorder", ":status"};
    const char *v1[] = {"v2", "200"};
    ASSERT_EQ(mqvpn_client_test_scan_headers(c, n1, v1, 2), 0);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_ok(c), 1);
    ASSERT_EQ(mqvpn_client_test_conn_peer_reorder(c), 1);

    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

TEST(dedup_echo_in_deciding_200_section_sets_flag)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);
    ASSERT_EQ(mqvpn_client_test_set_dedup_advertised(c, 1), 0);
    const char *n1[] = {"mqvpn-dedup", ":status"};
    const char *v1[] = {"v1", "200"};
    ASSERT_EQ(mqvpn_client_test_scan_headers(c, n1, v1, 2), 0);
    ASSERT_EQ(mqvpn_client_test_conn_peer_dedup(c), 1);
    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

TEST(dedup_echo_ignored_outside_deciding_200_section)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);
    ASSERT_EQ(mqvpn_client_test_set_dedup_advertised(c, 1), 0);
    const char *n1[] = {":status", "mqvpn-dedup"};
    const char *v1[] = {"103", "v1"};
    ASSERT_EQ(mqvpn_client_test_scan_headers(c, n1, v1, 2), 0);
    const char *n2[] = {":status"};
    const char *v2[] = {"200"};
    ASSERT_EQ(mqvpn_client_test_scan_headers(c, n2, v2, 1), 0);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_ok(c), 1);
    ASSERT_EQ(mqvpn_client_test_conn_peer_dedup(c), 0);
    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

TEST(dedup_echo_wrong_value_rejected)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);
    ASSERT_EQ(mqvpn_client_test_set_dedup_advertised(c, 1), 0);
    const char *n1[] = {"mqvpn-dedup", ":status"};
    const char *v1[] = {"v2", "200"};
    ASSERT_EQ(mqvpn_client_test_scan_headers(c, n1, v1, 2), 0);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_ok(c), 1);
    ASSERT_EQ(mqvpn_client_test_conn_peer_dedup(c), 0);
    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

static mqvpn_client_t *
make_dedup_log_client(void)
{
    g_log_n = 0;
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "1.2.3.4", 443);
    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = dummy_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;
    cbs.log = mock_log;
    mqvpn_client_t *c = mqvpn_client_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    return c;
}

TEST(dedup_echo_not_advertised_ignored)
{
    mqvpn_client_t *c = make_dedup_log_client();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);
    const char *n1[] = {"mqvpn-dedup", ":status"};
    const char *v1[] = {"v1", "200"};
    ASSERT_EQ(mqvpn_client_test_scan_headers(c, n1, v1, 2), 0);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_ok(c), 1);
    ASSERT_EQ(mqvpn_client_test_conn_peer_dedup(c), 0);
    ASSERT_EQ(mock_log_count_containing("mqvpn-dedup"), 0);
    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

TEST(dedup_advertised_not_accepted_logged_once)
{
    mqvpn_client_t *c = make_dedup_log_client();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);
    ASSERT_EQ(mqvpn_client_test_set_dedup_advertised(c, 1), 0);
    const char *n1[] = {":status"};
    const char *v1[] = {"200"};
    ASSERT_EQ(mqvpn_client_test_scan_headers(c, n1, v1, 1), 0);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_ok(c), 1);
    ASSERT_EQ(mqvpn_client_test_conn_peer_dedup(c), 0);
    ASSERT_EQ(mock_log_count_containing(
                  "server did not accept mqvpn-dedup; copies reach the application"),
              1);
    ASSERT_EQ(mock_log_count_containing("peer advertised mqvpn-dedup"), 0);
    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

TEST(echo_v1_rejected)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);

    /* The retired v1 value in the deciding 200 does not enable stamping. */
    const char *n1[] = {"mqvpn-reorder", ":status"};
    const char *v1[] = {"v1", "200"};
    ASSERT_EQ(mqvpn_client_test_scan_headers(c, n1, v1, 2), 0);
    ASSERT_EQ(mqvpn_client_test_conn_tunnel_ok(c), 1);
    ASSERT_EQ(mqvpn_client_test_conn_peer_reorder(c), 0);

    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

/* ── Per-user scheduler negotiation (client side) ── */

/* Scan an optional interim section, then the final section; return
 * has_peer_sched. NULL = header absent. */
static int
sched_echo_scan(const char *interim, const char *status, const char *sched_in_interim,
                const char *sched, int *out_sched)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    if (mqvpn_client_test_conn_alloc(c) != 0) return -99;
    const char *n[] = {":status", "mqvpn-scheduler"};
    if (interim) {
        const char *v[] = {interim, sched_in_interim ? sched_in_interim : ""};
        mqvpn_client_test_scan_headers(c, n, v, sched_in_interim ? 2 : 1);
    }
    const char *v[] = {status, sched ? sched : ""};
    mqvpn_client_test_scan_headers(c, n, v, sched ? 2 : 1);
    int has = mqvpn_client_test_conn_peer_sched(c, out_sched);
    mqvpn_client_test_conn_free(c);
    mqvpn_client_destroy(c);
    return has;
}

TEST(scan_headers_sched_echo_on_200)
{
    int s = -1;
    ASSERT_EQ(sched_echo_scan(NULL, "200", NULL, "minrtt", &s), 1);
    ASSERT_EQ(s, MQVPN_SCHED_MINRTT);
}

TEST(scan_headers_sched_echo_ignored_on_403)
{
    int s = -1;
    ASSERT_EQ(sched_echo_scan(NULL, "403", NULL, "minrtt", &s), 0);
}

TEST(scan_headers_sched_echo_interim_ignored)
{
    int s = -1;
    ASSERT_EQ(sched_echo_scan("103", "200", "minrtt", NULL, &s), 0);
}

TEST(scan_headers_no_sched_echo)
{
    int s = -1;
    ASSERT_EQ(sched_echo_scan(NULL, "200", NULL, NULL, &s), 0);
}

TEST(scan_headers_sched_echo_invalid)
{
    int s = -1;
    ASSERT_EQ(sched_echo_scan(NULL, "200", NULL, "bogus", &s), 0);
}

static int
slot_is_pending(mqvpn_client_t *c, mqvpn_path_handle_t h)
{
    const char *n = mqvpn_client_test_get_path_state_name(c, h, NULL);
    return n && strcmp(n, "PENDING") == 0;
}

TEST(add_path_held_stays_pending)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);
    ASSERT_EQ(mqvpn_client_test_force_established(c), 0);
    mqvpn_client_test_set_hold_extra_paths(c, 1);
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);
    ASSERT_EQ(slot_is_pending(c, h), 1);
    mqvpn_client_test_conn_free(c);
    mqvpn_client_destroy(c);
}

TEST(client_reset_clears_hold)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    mqvpn_client_test_set_hold_extra_paths(c, 1);
    mqvpn_client_test_reset_paths_for_reconnect(c);
    ASSERT_EQ(mqvpn_client_test_hold_extra_paths(c), 0);
    mqvpn_client_destroy(c);
}

TEST(ready_to_create_path_held_stays_pending)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);
    ASSERT_EQ(mqvpn_client_test_force_established(c), 0);
    mqvpn_client_test_reset_paths_for_reconnect(c); /* multipath_ready = 0 */
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);
    ASSERT_EQ(slot_is_pending(c, h), 1);
    mqvpn_client_test_set_hold_extra_paths(c, 1);
    mqvpn_client_test_ready_to_create_path(c);
    ASSERT_EQ(slot_is_pending(c, h), 1);
    mqvpn_client_test_conn_free(c);
    mqvpn_client_destroy(c);
}

TEST(release_before_multipath_ready_only_clears)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);
    ASSERT_EQ(mqvpn_client_test_force_established(c), 0);
    mqvpn_client_test_reset_paths_for_reconnect(c); /* multipath_ready = 0 */
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);
    mqvpn_client_test_set_hold_extra_paths(c, 1);
    mqvpn_client_test_release_path_hold(c);
    ASSERT_EQ(mqvpn_client_test_hold_extra_paths(c), 0);
    ASSERT_EQ(slot_is_pending(c, h), 1);
    mqvpn_client_test_conn_free(c);
    mqvpn_client_destroy(c);
}

TEST(release_without_echo_clears_hold)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);
    int s = -1;
    ASSERT_EQ(mqvpn_client_test_conn_peer_sched(c, &s), 0);
    mqvpn_client_test_set_hold_extra_paths(c, 1);
    mqvpn_client_test_release_path_hold(c);
    ASSERT_EQ(mqvpn_client_test_hold_extra_paths(c), 0);
    mqvpn_client_test_conn_free(c);
    mqvpn_client_destroy(c);
}

TEST(no_request_never_holds)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);
    mqvpn_client_test_ready_to_create_path(c);
    ASSERT_EQ(mqvpn_client_test_hold_extra_paths(c), 0);
    mqvpn_client_test_conn_free(c);
    mqvpn_client_destroy(c);
}


TEST(request_close_during_local_shutdown_keeps_closed_reason)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);

    /* mqvpn_client_disconnect sets shutting_down before xqc_conn_close,
     * and xquic destroys streams before the conn close-notify: the
     * pre-establishment stream close seen during a LOCAL shutdown must not
     * be classified as a PROTOCOL connect failure... */
    ASSERT_EQ(mqvpn_client_test_set_shutting_down(c, 1), 0);
    ASSERT_EQ(mqvpn_client_test_request_close_connect_ip(c), 0);
    ASSERT_EQ(g_tunnel_closed_count, 0);

    /* ...so the conn close-notify that follows still reports CLOSED. */
    ASSERT_EQ(mqvpn_client_test_notify_conn_closed(c), 0);
    ASSERT_EQ(g_tunnel_closed_count, 1);
    ASSERT_EQ(g_last_tunnel_closed_reason, MQVPN_ERR_CLOSED);

    ASSERT_EQ(mqvpn_client_test_set_shutting_down(c, 0), 0);
    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

TEST(request_close_server_rst_still_signals_protocol)
{
    mqvpn_client_t *c = make_test_client_with_closed_cb();
    ASSERT_EQ(mqvpn_client_test_conn_alloc(c), 0);

    /* Regression pin for the iOS unblock path: a server RST of the tunnel
     * stream before 200, with no local shutdown in progress, must still
     * signal a PROTOCOL connect failure. */
    ASSERT_EQ(mqvpn_client_test_request_close_connect_ip(c), 0);
    ASSERT_EQ(g_tunnel_closed_count, 1);
    ASSERT_EQ(g_last_tunnel_closed_reason, MQVPN_ERR_PROTOCOL);

    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
/* ── Hybrid tcp_max_flows pool-bound warn at client_new (config-load-time
 *    visibility for the lane's silent clamp) ── */

extern uint32_t mqvpn_tcp_lane_pool_flow_bound(void);

static int g_clamp_warn_count = 0;

static void
clamp_warn_log(mqvpn_log_level_t level, const char *msg, void *u)
{
    (void)u;
    if (level == MQVPN_LOG_WARN && strstr(msg, "tcp_max_flows") != NULL &&
        strstr(msg, "clamp") != NULL)
        g_clamp_warn_count++;
}

static mqvpn_client_t *
make_hybrid_client_with_flows(uint32_t flows)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "1.2.3.4", 443);
    /* Mirror the INI [Hybrid] bridge (mqvpn_config_apply_hybrid): a raw
     * struct copy with no setter validation, so flows==0 — which the file
     * parser accepts and the public setter rejects — reaches the library
     * exactly as it does from a config file. */
    mqvpn_hybrid_config_t h;
    mqvpn_hybrid_config_default(&h);
    h.enabled = 1;
    h.tcp_max_flows = flows;
    mqvpn_config_apply_hybrid(cfg, &h);

    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = dummy_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;
    cbs.log = clamp_warn_log;

    g_clamp_warn_count = 0;
    mqvpn_client_t *c = mqvpn_client_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    return c;
}

TEST(client_new_warns_tcp_max_flows_above_pool_bound)
{
    mqvpn_client_t *c =
        make_hybrid_client_with_flows(mqvpn_tcp_lane_pool_flow_bound() + 1);
    ASSERT_EQ(c != NULL, 1);
    /* The operator must learn at startup — not at tunnel establishment —
     * that the configured value will be clamped. */
    ASSERT_EQ(g_clamp_warn_count, 1);
    mqvpn_client_destroy(c);
}

TEST(client_new_quiet_tcp_max_flows_at_pool_bound)
{
    mqvpn_client_t *c = make_hybrid_client_with_flows(mqvpn_tcp_lane_pool_flow_bound());
    ASSERT_EQ(c != NULL, 1);
    ASSERT_EQ(g_clamp_warn_count, 0);
    mqvpn_client_destroy(c);
}

TEST(client_new_warn_keys_on_sanitized_flows)
{
    /* TcpMaxFlows=0 sanitizes to MQVPN_TCP_MAX_FLOWS_DEFAULT at tunnel
     * setup; the startup warn must key on that sanitized value, or the
     * iOS profile (default 256 > bound 64) misses the clamp until
     * establishment. Expectation is profile-derived so this test is exact
     * on every profile: quiet where the default fits the bound
     * (desktop/router 256 < 4096, Android 256 == 256), warning on iOS. */
    int expect = MQVPN_TCP_MAX_FLOWS_DEFAULT > mqvpn_tcp_lane_pool_flow_bound() ? 1 : 0;
    mqvpn_client_t *c = make_hybrid_client_with_flows(0);
    ASSERT_EQ(c != NULL, 1);
    ASSERT_EQ(g_clamp_warn_count, expect);
    mqvpn_client_destroy(c);
}
#endif /* MQVPN_HYBRID_TCP_LANE_ENABLED */

TEST(client_set_state_reconnecting_clears_handshake_start)
{
    mqvpn_client_t *c = make_test_client();

    ASSERT_EQ(mqvpn_client_test_force_state(c, MQVPN_STATE_CONNECTING), 0);
    ASSERT_NE(mqvpn_client_test_get_handshake_started_us(c), 0u);

    /* RECONNECTING is the path the watchdog itself triggers (via
     * cb_h3_conn_close); clearing here prevents a stale started_us from
     * being mistaken as "still in CONNECTING for a long time" if we later
     * re-enter CONNECTING and the new attempt should restart the timer. */
    ASSERT_EQ(mqvpn_client_test_force_state(c, MQVPN_STATE_RECONNECTING), 0);
    ASSERT_EQ(mqvpn_client_test_get_handshake_started_us(c), 0u);

    mqvpn_client_destroy(c);
}

TEST(get_interest_includes_handshake_stall_deadline)
{
    mqvpn_client_t *c = make_test_client();

    ASSERT_EQ(mqvpn_client_test_force_state(c, MQVPN_STATE_CONNECTING), 0);
    /* started_us=0 sentinel means "no active stall watch" — get_interest
     * must not be misled by an explicitly cleared timer. We instead trust
     * the value just set by client_set_state. */
    uint64_t started = mqvpn_client_test_get_handshake_started_us(c);
    ASSERT_NE(started, 0u);

    mqvpn_interest_t i = {0};
    i.struct_size = sizeof(i);
    ASSERT_EQ(mqvpn_client_get_interest(c, &i), MQVPN_OK);

    /* Watchdog fires no later than 5s from started_us. next_timer_ms must
     * not exceed that, else the platform's libevent timer would not wake the
     * client to run the watchdog before idle_time_out (120s) takes over. */
    ASSERT_EQ(i.next_timer_ms <= 5000, 1);

    mqvpn_client_destroy(c);
}

/* ── get_interest Recovery timer: retry-deadline wake (regression pin for
 *    commit 220a2e6) ──
 *
 * The Recovery block in mqvpn_client_get_interest must shorten next_timer_ms
 * to a path's `recreate_after_us` retry deadline. The bug (fixed in 220a2e6)
 * gated on `p->status == MQVPN_PATH_DEGRADED`, which missed CREATE_WAIT slots:
 * a slot that fails activation before it ever validated lands in CREATE_WAIT,
 * which projects to the public PENDING status, so the DEGRADED gate skipped
 * its armed retry timer and the tick fired only on some unrelated (30s+)
 * timer. The fix keys on `p->recreate_after_us > 0`, which is non-zero in
 * exactly CREATE_WAIT and DEGRADED. These are pure-function tests over
 * get_interest so the deadline-wake never needs a netns to verify.
 *
 * A fixed injected clock makes the arithmetic exact:
 * apply_path_activation_failure arms recreate_after_us = now + 5s
 * (PATH_RECREATE_DELAY_US, the first-retry backoff). */
static uint64_t g_recovery_fake_now_us = 0;
static uint64_t
recovery_fake_clock(void *ctx)
{
    (void)ctx;
    return g_recovery_fake_now_us;
}

static mqvpn_client_t *
make_recovery_test_client(void)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "1.2.3.4", 443);
    mqvpn_config_set_clock(cfg, recovery_fake_clock, NULL);

    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = dummy_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;
    cbs.state_changed = mock_state_changed;
    cbs.path_event = mock_path_event;

    mqvpn_client_t *c = mqvpn_client_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    return c;
}


/* Case 1: CREATE_WAIT slot with recreate_after_us = now + 5s. The retry
 * deadline (5000 ms) must clamp next_timer_ms below the 30s xquic wake. */
TEST(get_interest_recovery_create_wait_future_clamps_wake)
{
    g_recovery_fake_now_us = 1000000000ULL; /* arbitrary 1000 s base */
    mqvpn_client_t *c = make_recovery_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    /* PENDING -> CREATE_WAIT, arming recreate_after_us = base + 5s. */
    ASSERT_EQ(mqvpn_client_apply_path_activation_failure(c, h, g_recovery_fake_now_us),
              0);
    ASSERT_EQ(mqvpn_client_test_force_established(c), 0);
    ASSERT_EQ(mqvpn_client_test_set_next_wake_us(c, 30ULL * 1000000), 0);

    mqvpn_interest_t i = {0};
    i.struct_size = sizeof(i);
    ASSERT_EQ(mqvpn_client_get_interest(c, &i), MQVPN_OK);

    ASSERT_EQ(i.next_timer_ms > 0, 1);
    ASSERT_EQ(i.next_timer_ms <= 5000, 1);
    /* Exact: clamped to the 5s deadline, not the 30s xquic wake. */
    ASSERT_EQ(i.next_timer_ms, 5000);

    mqvpn_client_destroy(c);
}

/* Case 2: same CREATE_WAIT slot but the deadline is already in the past —
 * get_interest must force next_timer_ms to 1 (wake immediately). */
TEST(get_interest_recovery_create_wait_past_forces_1ms)
{
    g_recovery_fake_now_us = 1000000000ULL;
    mqvpn_client_t *c = make_recovery_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    ASSERT_EQ(mqvpn_client_apply_path_activation_failure(c, h, g_recovery_fake_now_us),
              0);
    ASSERT_EQ(mqvpn_client_test_force_established(c), 0);
    ASSERT_EQ(mqvpn_client_test_set_next_wake_us(c, 30ULL * 1000000), 0);

    /* Advance past the base+5s retry deadline. */
    g_recovery_fake_now_us += 10ULL * 1000000;

    mqvpn_interest_t i = {0};
    i.struct_size = sizeof(i);
    ASSERT_EQ(mqvpn_client_get_interest(c, &i), MQVPN_OK);
    ASSERT_EQ(i.next_timer_ms, 1);

    mqvpn_client_destroy(c);
}

/* Case 3: a fresh PENDING slot has recreate_after_us == 0, so the Recovery
 * block must contribute nothing — the xquic-requested wake passes through
 * untouched (NOT clamped to 5000, NOT forced to 1). Isolates the block by
 * seeding next_wake_us to a distinctive 8000 ms. */
TEST(get_interest_recovery_ignores_slot_without_retry_deadline)
{
    g_recovery_fake_now_us = 1000000000ULL;
    mqvpn_client_t *c = make_recovery_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);
    /* Fresh PENDING: recreate_after_us == 0, path_stable_since_us == 0. */

    ASSERT_EQ(mqvpn_client_test_force_established(c), 0);
    ASSERT_EQ(mqvpn_client_test_set_next_wake_us(c, 8ULL * 1000000), 0);

    mqvpn_interest_t i = {0};
    i.struct_size = sizeof(i);
    ASSERT_EQ(mqvpn_client_get_interest(c, &i), MQVPN_OK);
    ASSERT_EQ(i.next_timer_ms, 8000);

    mqvpn_client_destroy(c);
}

/* Case 4: an overdue retry deadline must stay inert while the client is not
 * ESTABLISHED. We arm CREATE_WAIT, force ESTABLISHED+multipath_ready, then
 * move to RECONNECTING (valid transition) so multipath_ready stays 1 and only
 * the state gate differs. reconnect_scheduled_us is 0, so the RECONNECTING
 * block does not fire either — the wake must pass through, not be forced to 1. */
TEST(get_interest_recovery_inert_when_not_established)
{
    g_recovery_fake_now_us = 1000000000ULL;
    mqvpn_client_t *c = make_recovery_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    ASSERT_EQ(mqvpn_client_apply_path_activation_failure(c, h, g_recovery_fake_now_us),
              0);
    ASSERT_EQ(mqvpn_client_test_set_next_wake_us(c, 8ULL * 1000000), 0);
    ASSERT_EQ(mqvpn_client_test_force_established(c), 0);
    ASSERT_EQ(mqvpn_client_test_force_state(c, MQVPN_STATE_RECONNECTING), 0);

    /* Deadline (base+5s) now in the past. */
    g_recovery_fake_now_us += 10ULL * 1000000;

    mqvpn_interest_t i = {0};
    i.struct_size = sizeof(i);
    ASSERT_EQ(mqvpn_client_get_interest(c, &i), MQVPN_OK);
    ASSERT_EQ(i.next_timer_ms, 8000);

    mqvpn_client_destroy(c);
}

/* ── get_interest: Stability timer (mqvpn_client.c §get_interest) ──
 *
 * The parallel of the Recovery-timer block above, but keyed on
 * path_stable_since_us (set on VALIDATING -> ACTIVE) instead of
 * recreate_after_us. Deadline = path_stable_since_us + PATH_STABLE_THRESHOLD_US
 * (30 s). Guard: path_stable_since_us > 0 && xquic_path_live. The block was a
 * documented ~3-4x throughput regression when it EXTENDED `ms` (0 -> 30000);
 * these tests pin the shorten-only / force-1ms / inert-guard behaviour so that
 * regression cannot silently return. Seeded via the fixed injected clock. */

/* Deadline in the future: clamp next_timer_ms down to the remaining time,
 * never past it. base-10s anchor -> stable_at = base+20s -> 20000 ms, below
 * the 30s xquic wake it must win against. */
TEST(get_interest_stability_future_clamps_wake)
{
    g_recovery_fake_now_us = 1000000000ULL; /* 1000 s base */
    mqvpn_client_t *c = make_recovery_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    ASSERT_EQ(mqvpn_client_test_force_established(c), 0);
    ASSERT_EQ(mqvpn_client_test_set_next_wake_us(c, 30ULL * 1000000), 0);
    /* stable_at = (base - 10s) + 30s = base + 20s. */
    ASSERT_EQ(mqvpn_client_test_set_path_stable_us(
                  c, h, g_recovery_fake_now_us - 10ULL * 1000000, 1),
              0);

    mqvpn_interest_t i = {0};
    i.struct_size = sizeof(i);
    ASSERT_EQ(mqvpn_client_get_interest(c, &i), MQVPN_OK);
    ASSERT_EQ(i.next_timer_ms, 20000);

    mqvpn_client_destroy(c);
}

/* Deadline already in the past: force next_timer_ms to 1 (wake immediately). */
TEST(get_interest_stability_past_forces_1ms)
{
    g_recovery_fake_now_us = 1000000000ULL;
    mqvpn_client_t *c = make_recovery_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    ASSERT_EQ(mqvpn_client_test_force_established(c), 0);
    ASSERT_EQ(mqvpn_client_test_set_next_wake_us(c, 30ULL * 1000000), 0);
    /* stable_at = (base - 40s) + 30s = base - 10s (overdue). */
    ASSERT_EQ(mqvpn_client_test_set_path_stable_us(
                  c, h, g_recovery_fake_now_us - 40ULL * 1000000, 1),
              0);

    mqvpn_interest_t i = {0};
    i.struct_size = sizeof(i);
    ASSERT_EQ(mqvpn_client_get_interest(c, &i), MQVPN_OK);
    ASSERT_EQ(i.next_timer_ms, 1);

    mqvpn_client_destroy(c);
}

/* Guard: the block must stay inert unless BOTH path_stable_since_us > 0 AND
 * xquic_path_live. A future deadline (would clamp to <30000) is seeded, but
 * with each half of the guard missing in turn the 8000 ms xquic wake must pass
 * through untouched. */
TEST(get_interest_stability_ignores_dead_path)
{
    g_recovery_fake_now_us = 1000000000ULL;
    mqvpn_client_t *c = make_recovery_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    ASSERT_EQ(mqvpn_client_test_force_established(c), 0);
    ASSERT_EQ(mqvpn_client_test_set_next_wake_us(c, 8ULL * 1000000), 0);

    /* Case A: stability anchor set but xquic_path_live == 0 -> inert. The
     * anchor is deliberately OVERDUE (base-40s -> stable_at = base-10s): if a
     * regression dropped only the `&& xquic_path_live` half of the guard, the
     * overdue branch would force ms to 1, diverging from the asserted 8000. A
     * future-dated anchor here would be vacuous (30000 > 8000 never shortens). */
    ASSERT_EQ(mqvpn_client_test_set_path_stable_us(
                  c, h, g_recovery_fake_now_us - 40ULL * 1000000, 0),
              0);
    mqvpn_interest_t i = {0};
    i.struct_size = sizeof(i);
    ASSERT_EQ(mqvpn_client_get_interest(c, &i), MQVPN_OK);
    ASSERT_EQ(i.next_timer_ms, 8000);

    /* Case B: xquic_path_live == 1 but no stability anchor -> inert. */
    ASSERT_EQ(mqvpn_client_test_set_path_stable_us(c, h, 0, 1), 0);
    mqvpn_interest_t i2 = {0};
    i2.struct_size = sizeof(i2);
    ASSERT_EQ(mqvpn_client_get_interest(c, &i2), MQVPN_OK);
    ASSERT_EQ(i2.next_timer_ms, 8000);

    mqvpn_client_destroy(c);
}

/* Two live-stable paths: next_timer_ms binds to the EARLIEST deadline. */
TEST(get_interest_stability_two_paths_takes_min_deadline)
{
    g_recovery_fake_now_us = 1000000000ULL;
    mqvpn_client_t *c = make_recovery_test_client();
    mqvpn_path_handle_t h1 = add_fake_path(c, NULL, NULL);
    mqvpn_path_handle_t h2 = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h1, (mqvpn_path_handle_t)-1);
    ASSERT_NE(h2, (mqvpn_path_handle_t)-1);

    ASSERT_EQ(mqvpn_client_test_force_established(c), 0);
    ASSERT_EQ(mqvpn_client_test_set_next_wake_us(c, 30ULL * 1000000), 0);
    /* Put the MINIMUM deadline on the FIRST-processed path (h1 = paths[0]) so a
     * genuine per-path min-comparison is REQUIRED to land on 5000: h1 stable_at
     * = base + 5s (sms 5000), h2 stable_at = base + 20s (sms 20000). If the loop
     * merely overwrote ms with each path's value (no `sms < ms` guard), h2 would
     * clobber 5000 back up to 20000 and the assertion would fail. */
    ASSERT_EQ(mqvpn_client_test_set_path_stable_us(
                  c, h1, g_recovery_fake_now_us - 25ULL * 1000000, 1),
              0);
    ASSERT_EQ(mqvpn_client_test_set_path_stable_us(
                  c, h2, g_recovery_fake_now_us - 10ULL * 1000000, 1),
              0);

    mqvpn_interest_t i = {0};
    i.struct_size = sizeof(i);
    ASSERT_EQ(mqvpn_client_get_interest(c, &i), MQVPN_OK);
    ASSERT_EQ(i.next_timer_ms, 5000);

    mqvpn_client_destroy(c);
}

/* Mixed: one FUTURE-deadline path and one OVERDUE path. The overdue path forces
 * ms to 1, and the future path (sms=20000) must NOT reopen it — the force-1 is a
 * floor, not a shorten candidate. Order-independent (whichever path lands last,
 * an overdue path anywhere yields 1). Distinct failure mode from the single-path
 * overdue case: it exercises the interaction between the shorten branch and the
 * force-1 branch across paths (a mutant that let a later future path re-extend
 * past the forced 1 would return 20000 here but still pass the single-path test). */
TEST(get_interest_stability_overdue_wins_over_future_path)
{
    g_recovery_fake_now_us = 1000000000ULL;
    mqvpn_client_t *c = make_recovery_test_client();
    mqvpn_path_handle_t h1 = add_fake_path(c, NULL, NULL);
    mqvpn_path_handle_t h2 = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h1, (mqvpn_path_handle_t)-1);
    ASSERT_NE(h2, (mqvpn_path_handle_t)-1);

    ASSERT_EQ(mqvpn_client_test_force_established(c), 0);
    ASSERT_EQ(mqvpn_client_test_set_next_wake_us(c, 30ULL * 1000000), 0);
    /* Overdue on the FIRST-processed path (h1 = paths[0]) so it forces ms=1
     * BEFORE the future path is seen; the future path (h2, sms 20000) must not
     * reopen that floor. Exercises the else-branch (force-1) → if-branch
     * (shorten) sequence across loop iterations, which neither the single-path
     * nor the both-future tests reach. h1 overdue: stable_at = base - 10s;
     * h2 future: stable_at = base + 20s. The reversed seed order (future first)
     * would not have required the overdue path to win. */
    ASSERT_EQ(mqvpn_client_test_set_path_stable_us(
                  c, h1, g_recovery_fake_now_us - 40ULL * 1000000, 1),
              0);
    ASSERT_EQ(mqvpn_client_test_set_path_stable_us(
                  c, h2, g_recovery_fake_now_us - 10ULL * 1000000, 1),
              0);

    mqvpn_interest_t i = {0};
    i.struct_size = sizeof(i);
    ASSERT_EQ(mqvpn_client_get_interest(c, &i), MQVPN_OK);
    ASSERT_EQ(i.next_timer_ms,
              1); /* overdue forces 1; later future 20000 never reopens it */

    mqvpn_client_destroy(c);
}

/* Direct guard for the documented regression the Stability block once caused:
 * it EXTENDED ms (0 -> 30000), pinning the libevent tick 30 s out and stalling
 * BBR pacing (~3-4x throughput loss). The block is shorten-ONLY. Here the xquic
 * wake (8000 ms) is already SHORTER than the stability deadline (base+20s ->
 * 20000 ms); the block must leave it untouched, NOT push it out to 20000. A
 * revived `sms < ms ? ...` -> `ms = sms` / extend regression fails here. */
TEST(get_interest_stability_future_does_not_extend_smaller_wake)
{
    g_recovery_fake_now_us = 1000000000ULL;
    mqvpn_client_t *c = make_recovery_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    ASSERT_EQ(mqvpn_client_test_force_established(c), 0);
    ASSERT_EQ(mqvpn_client_test_set_next_wake_us(c, 8ULL * 1000000), 0);
    /* stable_at = base + 20s -> sms = 20000, deliberately LARGER than 8000. */
    ASSERT_EQ(mqvpn_client_test_set_path_stable_us(
                  c, h, g_recovery_fake_now_us - 10ULL * 1000000, 1),
              0);

    mqvpn_interest_t i = {0};
    i.struct_size = sizeof(i);
    ASSERT_EQ(mqvpn_client_get_interest(c, &i), MQVPN_OK);
    ASSERT_EQ(i.next_timer_ms, 8000); /* unchanged — never extended to 20000 */

    mqvpn_client_destroy(c);
}

/* ── Path reactivation preconditions ── */

TEST(reactivate_path_null_client)
{
    ASSERT_EQ(mqvpn_client_reactivate_path(NULL, 1), MQVPN_ERR_INVALID_ARG);
}

TEST(reactivate_path_not_established)
{
    mqvpn_client_t *c = make_test_client();
    /* Client is in IDLE state — reactivate should fail */
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_IDLE);
    ASSERT_EQ(mqvpn_client_reactivate_path(c, 1), MQVPN_ERR_INVALID_STATE);

    /* Also fails with a real path handle — state check comes first */
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);
    ASSERT_EQ(mqvpn_client_reactivate_path(c, h), MQVPN_ERR_INVALID_STATE);

    /* Unknown handle 999 also fails with INVALID_STATE (not ESTABLISHED) */
    ASSERT_EQ(mqvpn_client_reactivate_path(c, 999), MQVPN_ERR_INVALID_STATE);

    mqvpn_client_destroy(c);
}

/* PR3 regression: mqvpn_client_reactivate_path's slot-eligibility gate must
 * accept PATH_LC_CREATE_WAIT. Pre-PR3 the only retry-pending state was
 * DEGRADED; PR3 split out CREATE_WAIT for sync-create-failure / post-
 * VALIDATING-removal slots, both of which map to the public PENDING status.
 * The original gate `status != DEGRADED && status != CLOSED` continued
 * rejecting these — so platform-driven reactivation on iface-up was a no-op,
 * forcing recovery into the slow library backoff loop. With backoff retries
 * each burning a unique xqc path_id, XQC_MAX_PATHS_COUNT (=8) was exhausted
 * within seconds and the connection collapsed when the surviving path also
 * faulted. Seen in ci_bench_failover.sh on commit 3956522. */

TEST(reactivate_slot_eligible_create_wait)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    /* Drive the slot into CREATE_WAIT (validating then xquic-side remove). */
    ASSERT_EQ(mqvpn_client_test_force_validating_then_remove(c, h, 99), 0);
    const char *name = mqvpn_client_test_get_path_state_name(c, h, NULL);
    ASSERT_NE(name, NULL);
    ASSERT_EQ(strcmp(name, "CREATE_WAIT"), 0);

    /* The slot-eligibility gate MUST accept CREATE_WAIT. */
    ASSERT_EQ(mqvpn_client_test_reactivate_slot_eligible(c, h), MQVPN_OK);

    mqvpn_client_destroy(c);
}

TEST(reactivate_slot_eligible_rejects_validating)
{
    /* The complement: a slot that's still in VALIDATING (xquic_path_live==1,
     * waiting on async PATH_CHALLENGE validation) must NOT be eligible —
     * reactivating it would burn a fresh xqc path_id while the existing one
     * is still alive. */
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_handle_t h = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);

    /* PENDING (freshly added) is also rejected: the cb_ready_to_create_path
     * drain owns first activation. */
    ASSERT_EQ(mqvpn_client_test_reactivate_slot_eligible(c, h), MQVPN_ERR_INVALID_STATE);

    mqvpn_client_destroy(c);
}

/* PR3 regression #2 + cleanup: the monitor's try_readd_removed_path (now
 * netmon_try_readd_removed_path, netmon_common.c)
 * called recovery_check_activation() which inspected public status to
 * tell if the synchronous activate half of add_path had succeeded.
 *
 * Pre-PR3 client_activate_path landed at PATH_LC_ACTIVE directly, so the
 * check (`status == MQVPN_PATH_ACTIVE`) hit. PR3 changed activate to
 * land at PATH_LC_VALIDATING (status projection: MQVPN_PATH_PENDING).
 * The platform check then misread sync success as transient failure and
 * recovery_rollback removed the just-allocated xqc path — burning a
 * unique xqc path_id per recovery iteration until XQC_MAX_PATHS_COUNT
 * was exhausted. Seen in ci_bench_failover.sh on commit 3956522.
 *
 * Fix: `mqvpn_client_add_path`'s `outcome` out-parameter reports the
 * synchronous activation outcome explicitly. The platform uses the
 * outcome enum directly instead of reverse-engineering it from status.
 * These tests pin the outcome semantics. */

TEST(add_path_with_outcome_null_outcome_acts_as_alias)
{
    /* If outcome==NULL the call must still return a valid handle and not
     * crash. */
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_handle_t h =
        mqvpn_client_add_path(c, NULL, fake_path_ops(), next_fake(), NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);
    mqvpn_client_destroy(c);
}

TEST(add_path_with_outcome_defers_to_ok_when_multipath_not_ready)
{
    /* Test harness client has c->state==IDLE and multipath_ready==0, so
     * add_path must NOT run sync activation — slot stays in true PENDING
     * and outcome is reported as OK (deferred). The pre-ABI-3 fd entry
     * point silently did this; the outcome parameter exposes the same
     * "deferred" state under MQVPN_ADD_PATH_OK. */
    mqvpn_client_t *c = make_test_client();
    mqvpn_add_path_outcome_t outcome = MQVPN_ADD_PATH_TRANSIENT_FAIL;
    mqvpn_path_handle_t h =
        mqvpn_client_add_path(c, NULL, fake_path_ops(), next_fake(), &outcome);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);
    ASSERT_EQ(outcome, MQVPN_ADD_PATH_OK);

    /* The slot lives in true PENDING (never activated). */
    const char *name = mqvpn_client_test_get_path_state_name(c, h, NULL);
    ASSERT_NE(name, NULL);
    ASSERT_EQ(strcmp(name, "PENDING"), 0);

    mqvpn_client_destroy(c);
}

TEST(add_path_with_outcome_invalid_args_return_minus_one)
{
    /* Sentinel is a value add_path never writes, so the assertions below
     * prove *outcome was left alone (it is written only when a handle was
     * allocated). */
    mqvpn_add_path_outcome_t outcome = MQVPN_ADD_PATH_TRANSIENT_FAIL;
    ASSERT_EQ(mqvpn_client_add_path(NULL, NULL, fake_path_ops(), next_fake(), &outcome),
              (mqvpn_path_handle_t)-1);
    ASSERT_EQ(outcome, MQVPN_ADD_PATH_TRANSIENT_FAIL);
    /* ops==NULL also rejected */
    mqvpn_client_t *c = make_test_client();
    ASSERT_EQ(mqvpn_client_add_path(c, NULL, NULL, next_fake(), &outcome),
              (mqvpn_path_handle_t)-1);
    ASSERT_EQ(outcome, MQVPN_ADD_PATH_TRANSIENT_FAIL);
    mqvpn_client_destroy(c);
}

/* ── Server client info ── */

TEST(server_get_client_info_null_safety)
{
    mqvpn_client_info_t info[4];
    int n = 0;
    ASSERT_EQ(mqvpn_server_get_client_info(NULL, info, 4, &n), MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(mqvpn_server_get_client_info(NULL, NULL, 4, &n), MQVPN_ERR_INVALID_ARG);
}

/* ── ABI 3 transport contract ── */


TEST(add_path_rejects_bad_ops)
{
    mqvpn_client_t *c = make_test_client();
    fake_transport_t *t = next_fake();
    mqvpn_path_ops_t bad = *fake_path_ops();
    bad.send = NULL;
    ASSERT_EQ(mqvpn_client_add_path(c, NULL, &bad, t, NULL), (mqvpn_path_handle_t)-1);
    bad = *fake_path_ops();
    bad.struct_size = 4; /* does not cover send */
    ASSERT_EQ(mqvpn_client_add_path(c, NULL, &bad, t, NULL), (mqvpn_path_handle_t)-1);
    ASSERT_EQ(mqvpn_client_add_path(c, NULL, NULL, t, NULL), (mqvpn_path_handle_t)-1);
    ASSERT_EQ(t->release_calls, 0u); /* failure: ownership stayed with caller */
    mqvpn_client_destroy(c);
}

TEST(add_path_rejects_oversized_local_addr_len)
{
    /* The slot's copy is skipped for an oversized length, but storing the
     * length would make every on_socket_recv() memcpy that many bytes out of
     * the slot into a stack sockaddr_storage. Reject before touching a slot. */
    mqvpn_client_t *c = make_test_client();
    fake_transport_t *t = next_fake();
    mqvpn_path_desc_t desc = {0};
    desc.struct_size = sizeof(desc);
    desc.local_addr_len = sizeof(desc.local_addr) + 1;
    ASSERT_EQ(mqvpn_client_add_path(c, &desc, fake_path_ops(), t, NULL),
              (mqvpn_path_handle_t)-1);
    mqvpn_path_info_t info[MQVPN_MAX_PATHS];
    int n = -1;
    ASSERT_EQ(mqvpn_client_get_paths(c, info, MQVPN_MAX_PATHS, &n), MQVPN_OK);
    ASSERT_EQ(n, 0); /* no slot was consumed */
    ASSERT_EQ(t->release_calls, 0u);
    mqvpn_client_destroy(c);
}

TEST(add_path_struct_size_partway_through_optional_field_ignores_it)
{
    /* struct_size ending inside get_stats: the pointer must NOT be taken
     * (a byte-prefix memcpy would leave a garbage non-NULL pointer). */
    mqvpn_client_t *c = make_test_client();
    fake_transport_t *t = next_fake();
    mqvpn_path_ops_t partial = *fake_path_ops();
    partial.struct_size = (uint32_t)(offsetof(mqvpn_path_ops_t, get_stats) + 1);
    mqvpn_path_handle_t h = mqvpn_client_add_path(c, NULL, &partial, t, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);
    mqvpn_stats_t st;
    ASSERT_EQ(mqvpn_client_get_stats(c, &st), MQVPN_OK);
    ASSERT_EQ(t->get_stats_calls, 0u); /* not installed */
    mqvpn_client_destroy(c);
    ASSERT_EQ(t->release_calls, 0u); /* release also beyond the prefix: not installed */
}

TEST(add_path_copies_ops_table)
{
    mqvpn_client_t *c = make_test_client();
    fake_transport_t *t = next_fake();
    mqvpn_path_ops_t *heap = malloc(sizeof(*heap));
    *heap = *fake_path_ops();
    mqvpn_path_handle_t h = mqvpn_client_add_path(c, NULL, heap, t, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);
    memset(heap, 0xFF, sizeof(*heap));
    free(heap); /* ASan: any later use of the caller's table is a UAF */
    ASSERT_EQ(mqvpn_client_drop_path(c, h), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_on_platform_path_released(c, h), MQVPN_OK);
    ASSERT_EQ(t->release_calls, 1u);
    mqvpn_client_destroy(c);
}

TEST(null_ctx_minimal_ops_is_legal)
{
    mqvpn_client_t *c = make_test_client();
    mqvpn_path_handle_t h =
        mqvpn_client_add_path(c, NULL, fake_path_ops_minimal(), NULL, NULL);
    ASSERT_NE(h, (mqvpn_path_handle_t)-1);
    /* it really sends with a NULL ctx */
    uint8_t pkt[16] = {0};
    mqvpn_datagram_t d = {pkt, sizeof(pkt)};
    unsigned before = g_fake_stateless_sends;
    ASSERT_EQ(mqvpn_client_test_transport_send(c, h, &d, 1), 1);
    ASSERT_EQ(g_fake_stateless_sends, before + 1);
    mqvpn_stats_t st;
    ASSERT_EQ(mqvpn_client_get_stats(c, &st), MQVPN_OK);
    ASSERT_EQ(st.udp_tx_sends, 0u); /* no get_stats: contributes nothing */
    ASSERT_EQ(st.bytes_tx, 16u);    /* but the core still counts bytes */
    ASSERT_EQ(mqvpn_client_drop_path(c, h), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_on_platform_path_released(c, h), MQVPN_OK);
    mqvpn_client_destroy(c);
}

TEST(released_ordering_and_retired_stats_survive_cycles)
{
    mqvpn_client_t *c = make_test_client();
    uint64_t expect_sends = 0;
    for (int i = 0; i < 100; i++) {
        fake_transport_t *t;
        mqvpn_path_handle_t h = add_fake_path(c, NULL, &t);
        ASSERT_NE(h, (mqvpn_path_handle_t)-1);
        t->sends_accepted = 7; /* pretend traffic happened (what get_stats reports) */
        t->datagrams_accepted = 7;
        expect_sends += 7;
        ASSERT_EQ(mqvpn_client_drop_path(c, h), MQVPN_OK);
        ASSERT_EQ(mqvpn_client_on_platform_path_released(c, h), MQVPN_OK);
        ASSERT_EQ(t->get_stats_calls, 1u);
        ASSERT_EQ(t->release_calls, 1u);
        /* duplicate notification: no-op, no second release */
        ASSERT_EQ(mqvpn_client_on_platform_path_released(c, h), MQVPN_OK);
        ASSERT_EQ(t->release_calls, 1u);
        mqvpn_stats_t st;
        ASSERT_EQ(mqvpn_client_get_stats(c, &st), MQVPN_OK);
        ASSERT_EQ(st.udp_tx_sends, expect_sends); /* retired, never double counted */
    }
    /* The slot was reused every time: the table did not grow. */
    mqvpn_path_info_t info[MQVPN_MAX_PATHS];
    int n = 0;
    ASSERT_EQ(mqvpn_client_get_paths(c, info, MQVPN_MAX_PATHS, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    mqvpn_client_destroy(c);
}

TEST(add_while_dropped_slot_unreleased_appends)
{
    mqvpn_client_t *c = make_test_client();
    fake_transport_t *t0;
    mqvpn_path_handle_t h0 = add_fake_path(c, NULL, &t0);
    ASSERT_EQ(mqvpn_client_drop_path(c, h0), MQVPN_OK);
    /* Not yet released: the next add must not recycle this slot. */
    fake_transport_t *t1;
    mqvpn_path_handle_t h1 = add_fake_path(c, NULL, &t1);
    ASSERT_NE(h1, (mqvpn_path_handle_t)-1);
    ASSERT_NE(h1, h0);
    mqvpn_path_info_t info[MQVPN_MAX_PATHS];
    int n = 0;
    ASSERT_EQ(mqvpn_client_get_paths(c, info, MQVPN_MAX_PATHS, &n), MQVPN_OK);
    ASSERT_EQ(n, 2);
    /* Late release still lands on the old handle. */
    ASSERT_EQ(mqvpn_client_on_platform_path_released(c, h0), MQVPN_OK);
    ASSERT_EQ(t0->release_calls, 1u);
    ASSERT_EQ(t1->release_calls, 0u);
    mqvpn_client_destroy(c);
}

TEST(released_on_pending_slot_is_invalid_state)
{
    /* PENDING is the reachable non-DROPPED state without a handshake; the
     * contract is the same for every state other than CLOSED_DROPPED/FREE. */
    mqvpn_client_t *c = make_test_client();
    fake_transport_t *t;
    mqvpn_path_handle_t h = add_fake_path(c, NULL, &t);
    ASSERT_EQ(mqvpn_client_on_platform_path_released(c, h), MQVPN_ERR_INVALID_STATE);
    ASSERT_EQ(t->release_calls, 0u);
    ASSERT_EQ(mqvpn_client_on_platform_path_released(c, 9999), MQVPN_ERR_INVALID_ARG);
    mqvpn_client_destroy(c); /* destroy finalises the still-attached ctx */
    ASSERT_EQ(t->release_calls, 1u);
}

TEST(get_stats_failure_consumes_nothing_but_release_runs)
{
    mqvpn_client_t *c = make_test_client();
    fake_transport_t *t;
    mqvpn_path_handle_t h = add_fake_path(c, NULL, &t);
    t->stats_rc = MQVPN_ERR_ENGINE;
    t->sends_accepted = 5;
    mqvpn_stats_t st;
    ASSERT_EQ(mqvpn_client_get_stats(c, &st), MQVPN_OK);
    ASSERT_EQ(st.udp_tx_sends, 0u); /* live snapshot unavailable → nothing */
    ASSERT_EQ(mqvpn_client_drop_path(c, h), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_on_platform_path_released(c, h), MQVPN_OK);
    ASSERT_EQ(t->release_calls, 1u);
    ASSERT_EQ(mqvpn_client_get_stats(c, &st), MQVPN_OK);
    ASSERT_EQ(st.udp_tx_sends, 0u); /* failed harvest retired nothing */
    mqvpn_client_destroy(c);
}

TEST(destroy_finalises_every_attached_ctx_once)
{
    mqvpn_client_t *c = make_test_client();
    fake_transport_t *ta, *tb;
    add_fake_path(c, NULL, &ta);
    add_fake_path(c, NULL, &tb);
    mqvpn_client_destroy(c);
    ASSERT_EQ(ta->release_calls, 1u);
    ASSERT_EQ(tb->release_calls, 1u);
    /* destroy() in CONNECTING sends nothing, so "a destroy-time send reaches
     * the transport" is unobservable here (covered by the e2e teardown). The
     * invariant that matters is observable: no send may ever arrive after
     * release(). */
    ASSERT_EQ(ta->send_after_release, 0u);
    ASSERT_EQ(tb->send_after_release, 0u);
}

/* Drives a real xquic connect attempt: the Initial packet goes through a
 * per-path send callback → ops.send SYNCHRONOUSLY inside
 * mqvpn_client_connect() (xqc_client_connect → xqc_engine_conn_logic).
 * Which callback is the TX-batch decision, not the multipath one:
 * cb_write_mmsg_ex here (udp_gso defaults on, so init_xquic_engine registers
 * write_mmsg_ex), cb_write_socket_ex where that registration is skipped.
 * Never cb_write_socket. Server address 127.0.0.1:1 is never reached; only
 * the transport's view matters. What xquic does NOT do under mqvpn's tick
 * loop: re-offer an Initial that was never accepted. Not because no timer is
 * armed — the idle and keepalive timers are armed at connection create — but
 * because xqc_engine_main_logic only pops connections whose wakeup time is
 * due, and those are 10-15 s out; mqvpn also never calls
 * xqc_conn_continue_send
 * — so tests must not assert a retry on tick; the "packet kept, re-offered
 * later" half of the WOULD_BLOCK contract is xquic's xqc_path_send_packets
 * contract and is covered end to end by the e2e / GSO bench parity.
 * add_path == 0 creates NO slot. The fixture takes the caller's config
 * (server address set here) and frees it. clocked: run on recovery_fake_clock
 * from a non-zero base (0 reads as "never reported" in the per-path
 * send-failure log guard and as "not started" in the handshake stall
 * watchdog) and count tunnel_closed. */
static mqvpn_client_t *
connecting_client(mqvpn_config_t *cfg, fake_transport_t **out, fake_mode_t mode,
                  int add_path, int clocked)
{
    g_log_n = 0; /* every connect test starts with an empty log capture */
    mqvpn_config_set_server(cfg, "127.0.0.1", 1);
    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = dummy_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;
    cbs.log = mock_log; /* the "socket exception" / contract-violation checks read this */
    if (clocked) {
        g_recovery_fake_now_us = 1000000;
        mqvpn_config_set_clock(cfg, recovery_fake_clock, NULL);
        cbs.tunnel_closed = mock_tunnel_closed;
    }
    mqvpn_client_t *c = mqvpn_client_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    fake_transport_t *t = next_fake();
    t->mode = mode;
    *out = t;
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(1);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    mqvpn_client_set_server_addr(c, (struct sockaddr *)&sa, sizeof(sa));
    if (add_path) {
        mqvpn_path_handle_t h = mqvpn_client_add_path(c, NULL, fake_path_ops(), t, NULL);
        ASSERT_NE(h, (mqvpn_path_handle_t)-1);
    }
    return c;
}

static mqvpn_client_t *
make_connecting_client_cfg(mqvpn_config_t *cfg, fake_transport_t **out, fake_mode_t mode,
                           int add_path)
{
    return connecting_client(cfg, out, mode, add_path, 0);
}

static mqvpn_client_t *
make_connecting_client(fake_transport_t **out, fake_mode_t mode, int add_path)
{
    return connecting_client(mqvpn_config_new(), out, mode, add_path, 0);
}

static mqvpn_client_t *
make_clocked_connecting_client(fake_transport_t **out, fake_mode_t mode)
{
    return connecting_client(mqvpn_config_new(), out, mode, 1, 1);
}

/* A server that never answers: the watchdog's close is reported as the
 * usual MQVPN_ERR_CLOSED (mobile reconnects only on that reason), and the
 * timeout is readable beside it until the next attempt starts. */
TEST(handshake_timeout_flag)
{
    fake_transport_t *t;
    mqvpn_client_t *c = make_clocked_connecting_client(&t, FAKE_ACCEPT_ALL);
    mqvpn_path_info_t info[1];
    int n = 0;
    ASSERT_EQ(mqvpn_client_get_paths(c, info, 1, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    mqvpn_path_handle_t h = -1;
    g_tunnel_closed_count = 0;
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_handshake_timed_out(c, &h), 0);

    g_recovery_fake_now_us += STALL_THRESHOLD_US;
    mqvpn_client_tick(c); /* the watchdog closes the connection */
    ASSERT_EQ(mqvpn_client_handshake_timed_out(c, &h), 1);
    ASSERT_EQ(h, info[0].handle);
    ASSERT_EQ(g_tunnel_closed_count, 0); /* xquic still drains the close */

    g_recovery_fake_now_us += 10 * 1000000;
    mqvpn_client_tick(c);
    ASSERT_EQ(g_tunnel_closed_count, 1);
    ASSERT_EQ(g_last_tunnel_closed_reason, MQVPN_ERR_CLOSED);
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_RECONNECTING);
    ASSERT_EQ(mqvpn_client_handshake_timed_out(c, NULL), 1);

    g_recovery_fake_now_us += 60 * 1000000; /* past any reconnect delay */
    mqvpn_client_tick(c);
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_CONNECTING);
    ASSERT_EQ(mqvpn_client_handshake_timed_out(c, &h), 0);
    mqvpn_client_destroy(c);
}

/* The cause the path carries, read with the platform's getter. */
static mqvpn_path_fail_t
path_fail_of(const mqvpn_client_t *c, mqvpn_path_handle_t h)
{
    mqvpn_path_fail_t fail = (mqvpn_path_fail_t)-1;
    mqvpn_platform_reason_t reason;
    mqvpn_path_status_t st;
    ASSERT_EQ(mqvpn_client_get_path_fail(c, h, &fail, &reason, &st), 0);
    return fail;
}

/* The connection the watchdog gave up on ran on the primary: that path got
 * no answer, and still says so while the client retries. */
TEST(path_fail_no_answer_on_stalled_primary)
{
    fake_transport_t *t;
    mqvpn_client_t *c = make_clocked_connecting_client(&t, FAKE_ACCEPT_ALL);
    mqvpn_path_info_t info[1];
    int n = 0;
    ASSERT_EQ(mqvpn_client_get_paths(c, info, 1, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    mqvpn_path_handle_t h = info[0].handle;
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);
    ASSERT_EQ(path_fail_of(c, h), MQVPN_PATH_FAIL_NONE);

    g_recovery_fake_now_us += STALL_THRESHOLD_US;
    mqvpn_client_tick(c);
    ASSERT_EQ(mqvpn_client_handshake_timed_out(c, NULL), 1);
    mqvpn_path_fail_t fail;
    mqvpn_platform_reason_t reason;
    mqvpn_path_status_t st;
    ASSERT_EQ(mqvpn_client_get_path_fail(c, h, &fail, &reason, &st), 0);
    ASSERT_EQ(fail, MQVPN_PATH_FAIL_NO_ANSWER);
    ASSERT_EQ(st, MQVPN_PATH_PENDING);

    g_recovery_fake_now_us += 10 * 1000000;
    mqvpn_client_tick(c);
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_RECONNECTING);
    ASSERT_EQ(path_fail_of(c, h), MQVPN_PATH_FAIL_NO_ANSWER);
    g_recovery_fake_now_us += 60 * 1000000; /* the next attempt resets the path */
    mqvpn_client_tick(c);
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_CONNECTING);
    ASSERT_EQ(path_fail_of(c, h), MQVPN_PATH_FAIL_NO_ANSWER);

    ASSERT_EQ(mqvpn_client_get_path_fail(c, h + 100, &fail, &reason, &st), -1);
    ASSERT_EQ(mqvpn_client_get_path_fail(NULL, h, &fail, &reason, &st), -1);
    mqvpn_client_destroy(c);
}

/* A path whose sends fail before it came up says so, and the watchdog keeps
 * that cause rather than the vaguer "no answer". */
TEST(path_fail_send_before_active)
{
    fake_transport_t *t;
    mqvpn_client_t *c = make_clocked_connecting_client(&t, FAKE_FAILED);
    mqvpn_path_info_t info[1];
    int n = 0;
    ASSERT_EQ(mqvpn_client_get_paths(c, info, 1, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    mqvpn_path_handle_t h = info[0].handle;
    ASSERT_EQ(path_fail_of(c, h), MQVPN_PATH_FAIL_NONE);
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK); /* the Initial's send fails */
    ASSERT_EQ(path_fail_of(c, h), MQVPN_PATH_FAIL_SEND);

    /* the watchdog's CLOSE goes out, so only the watchdog can change the cause */
    t->mode = FAKE_ACCEPT_ALL;
    g_recovery_fake_now_us += STALL_THRESHOLD_US;
    mqvpn_client_tick(c);
    ASSERT_EQ(mqvpn_client_handshake_timed_out(c, NULL), 1);
    ASSERT_EQ(path_fail_of(c, h), MQVPN_PATH_FAIL_SEND);
    mqvpn_client_destroy(c);
}

/* A failure already reported for the connection is its cause: a rejected
 * certificate whose close still drains at the watchdog's mark is no timeout
 * and no "no answer" on the path. The watchdog still aborts. */
TEST(stall_after_reported_failure_is_no_timeout)
{
    fake_transport_t *t;
    mqvpn_client_t *c = make_clocked_connecting_client(&t, FAKE_ACCEPT_ALL);
    mqvpn_path_info_t info[1];
    int n = 0;
    ASSERT_EQ(mqvpn_client_get_paths(c, info, 1, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    mqvpn_path_handle_t h = info[0].handle;
    g_tunnel_closed_count = 0;
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);
    /* what cb_cert_verify does on a rejected certificate */
    ASSERT_EQ(mqvpn_client_test_signal_connect_fail(c, MQVPN_ERR_TLS, 0), 0);
    ASSERT_EQ(g_tunnel_closed_count, 1);

    g_recovery_fake_now_us += STALL_THRESHOLD_US;
    mqvpn_client_tick(c);
    ASSERT_EQ(mock_log_count_containing("handshake stalled"), 1); /* it fired */
    ASSERT_EQ(mqvpn_client_handshake_timed_out(c, NULL), 0);
    ASSERT_EQ(path_fail_of(c, h), MQVPN_PATH_FAIL_NONE);

    g_recovery_fake_now_us += 10 * 1000000;
    mqvpn_client_tick(c); /* its close drained; no retry after a TLS failure */
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_CLOSED);
    ASSERT_EQ(g_tunnel_closed_count, 1);
    ASSERT_EQ(g_last_tunnel_closed_reason, MQVPN_ERR_TLS);
    ASSERT_EQ(path_fail_of(c, h), MQVPN_PATH_FAIL_NONE);
    mqvpn_client_destroy(c);
}

/* A failed send names only the attempt it happened in: the next attempt,
 * whose sends work, stalls with no answer. */
TEST(send_failure_names_only_its_attempt)
{
    fake_transport_t *t;
    mqvpn_client_t *c = make_clocked_connecting_client(&t, FAKE_FAILED);
    mqvpn_path_info_t info[1];
    int n = 0;
    ASSERT_EQ(mqvpn_client_get_paths(c, info, 1, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    mqvpn_path_handle_t h = info[0].handle;
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);
    ASSERT_EQ(path_fail_of(c, h), MQVPN_PATH_FAIL_SEND);
    g_recovery_fake_now_us += STALL_THRESHOLD_US;
    mqvpn_client_tick(c); /* attempt 1 times out */
    g_recovery_fake_now_us += 10 * 1000000;
    mqvpn_client_tick(c);
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_RECONNECTING);
    ASSERT_EQ(path_fail_of(c, h), MQVPN_PATH_FAIL_SEND);

    t->mode = FAKE_ACCEPT_ALL;
    g_recovery_fake_now_us += 60 * 1000000; /* past any reconnect delay */
    mqvpn_client_tick(c);
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_CONNECTING);
    ASSERT_EQ(path_fail_of(c, h), MQVPN_PATH_FAIL_NONE);
    g_recovery_fake_now_us += STALL_THRESHOLD_US;
    mqvpn_client_tick(c); /* attempt 2 times out */
    ASSERT_EQ(mqvpn_client_handshake_timed_out(c, NULL), 1);
    ASSERT_EQ(path_fail_of(c, h), MQVPN_PATH_FAIL_NO_ANSWER);
    mqvpn_client_destroy(c);
}

/* A send failure on a path that is up is no reason it did not come up. */
TEST(send_failure_on_active_path_sets_nothing)
{
    fake_transport_t *t;
    mqvpn_client_t *c = make_connecting_client(&t, FAKE_FAILED, 1);
    mqvpn_path_info_t info[1];
    int n = 0;
    ASSERT_EQ(mqvpn_client_get_paths(c, info, 1, &n), MQVPN_OK);
    ASSERT_EQ(n, 1);
    mqvpn_path_handle_t h = info[0].handle;
    ASSERT_EQ(mqvpn_client_test_force_validating(c, h, 0), 0);
    mqvpn_client_test_validation_ok(c, h);
    mqvpn_path_fail_t fail;
    mqvpn_platform_reason_t reason;
    mqvpn_path_status_t st;
    ASSERT_EQ(mqvpn_client_get_path_fail(c, h, &fail, &reason, &st), 0);
    ASSERT_EQ(st, MQVPN_PATH_ACTIVE);

    uint8_t a[10] = {0};
    mqvpn_datagram_t d = {a, sizeof(a)};
    ASSERT_EQ(mqvpn_client_test_transport_send(c, h, &d, 1), MQVPN_TX_FAILED);
    ASSERT_EQ(path_fail_of(c, h), MQVPN_PATH_FAIL_NONE);
    mqvpn_client_destroy(c);
}

static mqvpn_client_t *g_fail_client;
static int g_event_fail_rc;
static mqvpn_path_fail_t g_event_fail;
static mqvpn_platform_reason_t g_event_reason;
static mqvpn_path_status_t g_event_status;

/* A path_event callback that reads the cause, as the platform's does. */
static void
mock_path_event_reads_fail(mqvpn_path_handle_t h, mqvpn_path_status_t s, void *u)
{
    (void)s;
    (void)u;
    g_event_fail_rc = mqvpn_client_get_path_fail(g_fail_client, h, &g_event_fail,
                                                 &g_event_reason, &g_event_status);
}

/* The path.closed of a platform drop already says why. */
TEST(path_fail_dropped_is_set_before_the_event)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "1.2.3.4", 443);
    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = dummy_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;
    cbs.path_event = mock_path_event_reads_fail;
    mqvpn_client_t *c = mqvpn_client_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    ASSERT_NOT_NULL(c);
    g_fail_client = c;
    mqvpn_path_handle_t h1 = add_fake_path(c, NULL, NULL);
    mqvpn_path_handle_t h2 = add_fake_path(c, NULL, NULL);
    ASSERT_NE(h1, (mqvpn_path_handle_t)-1);
    ASSERT_NE(h2, (mqvpn_path_handle_t)-1);
    ASSERT_EQ(g_event_fail_rc, 0);
    ASSERT_EQ(g_event_fail, MQVPN_PATH_FAIL_NONE); /* path.adding carries nothing */

    mqvpn_platform_path_event_info_t info = {
        .iface = "eth0", .reason = MQVPN_PLATFORM_REASON_CARRIER_LOST};
    g_event_fail_rc = -2;
    ASSERT_EQ(mqvpn_client_on_platform_path_dropped(c, h1, &info), MQVPN_OK);
    ASSERT_EQ(g_event_fail_rc, 0);
    ASSERT_EQ(g_event_fail, MQVPN_PATH_FAIL_DROPPED);
    ASSERT_EQ(g_event_reason, MQVPN_PLATFORM_REASON_CARRIER_LOST);
    ASSERT_EQ(g_event_status, MQVPN_PATH_CLOSED);

    g_event_fail_rc = -2;
    ASSERT_EQ(mqvpn_client_drop_path(c, h2), MQVPN_OK); /* no reason given */
    ASSERT_EQ(g_event_fail_rc, 0);
    ASSERT_EQ(g_event_fail, MQVPN_PATH_FAIL_DROPPED);
    ASSERT_EQ(g_event_reason, MQVPN_PLATFORM_REASON_UNKNOWN);
    g_fail_client = NULL;
    mqvpn_client_destroy(c);
}

TEST(send_accept_all_carries_initial_packet_and_bytes)
{
    fake_transport_t *t;
    mqvpn_client_t *c = make_connecting_client(&t, FAKE_ACCEPT_ALL, 1);
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);
    ASSERT_EQ(t->send_calls, 1u); /* the Initial, sent synchronously by connect() */
    mqvpn_client_tick(c);
    ASSERT_NE(t->n_captured, 0u);
    ASSERT_NE(t->captured_len[0], 0u);
    mqvpn_stats_t st;
    ASSERT_EQ(mqvpn_client_get_stats(c, &st), MQVPN_OK);
    uint64_t sum = 0;
    for (unsigned i = 0; i < t->n_captured; i++)
        sum += t->captured_len[i];
    ASSERT_EQ(st.bytes_tx, sum); /* core derives bytes from the accepted prefix */
    ASSERT_EQ(st.udp_tx_sends, (uint64_t)t->sends_accepted);
    mqvpn_client_destroy(c);
    ASSERT_EQ(t->send_after_release,
              0u); /* destroy releases only after the engine is gone */
}

TEST(would_block_keeps_connection_alive_and_counts_nothing)
{
    fake_transport_t *t;
    mqvpn_client_t *c = make_connecting_client(&t, FAKE_WOULD_BLOCK, 1);
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);
    ASSERT_EQ(t->send_calls, 1u);
    ASSERT_EQ(t->n_captured, 0u); /* nothing accepted */
    ASSERT_EQ(mqvpn_client_get_state(c),
              MQVPN_STATE_CONNECTING); /* EAGAIN never closes */
    ASSERT_EQ(mock_log_count_containing("socket exception"), 0);
    mqvpn_stats_t st;
    ASSERT_EQ(mqvpn_client_get_stats(c, &st), MQVPN_OK);
    ASSERT_EQ(st.bytes_tx, 0u);
    ASSERT_EQ(st.udp_tx_sends, 0u); /* a WOULD_BLOCK call is not a send */
    mqvpn_client_tick(c);
    /* Liveness: the connection is still there to close — its CONNECTION_CLOSE
     * is offered to the same transport. */
    ASSERT_EQ(mqvpn_client_disconnect(c), MQVPN_OK);
    ASSERT_EQ(t->send_calls, 2u);
    mqvpn_client_destroy(c);
}

/* A block must be transient, not latching: after WOULD_BLOCK the core must
 * keep offering to the same transport and take its next acceptance normally.
 * The sibling half of the contract — the *same* datagram coming back — is
 * deliberately not asserted here; see the make_connecting_client comment on
 * why no re-offer can happen inside a tick (the connection's wakeup is 10-15s
 * out and mqvpn never calls xqc_conn_continue_send). That half is covered by
 * the netns e2e and the GSO bench parity. */
TEST(would_block_does_not_latch_the_transport)
{
    fake_transport_t *t;
    mqvpn_client_t *c = make_connecting_client(&t, FAKE_ACCEPT_ALL, 1);
    t->block_first_n = 1; /* the Initial blocks, everything after is accepted */

    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);
    ASSERT_EQ(t->send_calls, 1u);
    ASSERT_EQ(t->n_captured, 0u); /* blocked: nothing accepted */
    ASSERT_EQ(t->sends_accepted, 0u);
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_CONNECTING);
    ASSERT_EQ(mock_log_count_containing("socket exception"), 0);
    mqvpn_client_tick(c);

    /* The next datagram the core produces is offered to the same transport and
     * is accepted — the block left no sticky state on either side. */
    ASSERT_EQ(mqvpn_client_disconnect(c), MQVPN_OK);
    ASSERT_EQ(t->send_calls, 2u);
    ASSERT_EQ(t->sends_accepted, 1u);
    ASSERT_EQ(t->n_captured, 1u);
    ASSERT_NE(t->captured_len[0], 0u);

    mqvpn_stats_t st;
    ASSERT_EQ(mqvpn_client_get_stats(c, &st), MQVPN_OK);
    ASSERT_EQ(st.udp_tx_sends, 1u); /* the blocked call is still not a send */
    ASSERT_EQ(st.bytes_tx, (uint64_t)t->captured_len[0]);
    mqvpn_client_destroy(c);
}

TEST(failed_with_sibling_attached_is_eagain_not_close)
{
    fake_transport_t *t;
    mqvpn_client_t *c = make_connecting_client(&t, FAKE_FAILED, 1);
    fake_transport_t *sibling = next_fake();
    ASSERT_NE(mqvpn_client_add_path(c, NULL, fake_path_ops(), sibling, NULL),
              (mqvpn_path_handle_t)-1);
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);
    /* downgrade policy: another slot is attached → EAGAIN → connection lives */
    ASSERT_EQ(mock_log_count_containing("socket exception"), 0);
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_CONNECTING);
    mqvpn_client_tick(c);
    ASSERT_EQ(mqvpn_client_disconnect(c), MQVPN_OK); /* liveness: CLOSE is offered */
    ASSERT_EQ(t->send_calls, 2u);
    mqvpn_client_destroy(c);
}

TEST(failed_on_sole_attached_slot_is_downgraded_to_eagain)
{
    /* Documented single-path downgrade (macOS route-flux rationale in
     * path_send_dead_retcode): an attached slot whose send fails is EAGAIN,
     * never ERROR — the connection survives. */
    fake_transport_t *t;
    mqvpn_client_t *c = make_connecting_client(&t, FAKE_FAILED, 1);
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);
    ASSERT_EQ(mock_log_count_containing("socket exception"), 0);
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_CONNECTING);
    mqvpn_client_tick(c);
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_CONNECTING);
    ASSERT_EQ(mqvpn_client_disconnect(c), MQVPN_OK);
    ASSERT_EQ(t->send_calls, 2u);
    mqvpn_client_destroy(c);
}

TEST(no_attached_slot_maps_to_socket_error_and_closes)
{
    /* Zero slots: path_send_dead_retcode() has no sibling to downgrade to, so
     * the Initial's send maps to XQC_SOCKET_ERROR; xquic marks the conn
     * CLOSED inside connect() ("socket exception, close connection") and
     * delivers conn_close_notify on the next engine pass. */
    fake_transport_t *t;
    mqvpn_client_t *c = make_connecting_client(&t, FAKE_ACCEPT_ALL, 0);
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_get_state(c), MQVPN_STATE_CONNECTING);
    ASSERT_EQ(t->send_calls, 0u);
    mqvpn_client_tick(c);
    ASSERT_NE(mqvpn_client_get_state(c),
              MQVPN_STATE_CONNECTING); /* RECONNECTING or CLOSED */
    /* the log bridge drops xquic's per-send error lines, not this one */
    ASSERT_NE(mock_log_count_containing("socket exception, close connection"), 0);
    mqvpn_client_destroy(c);
}

/* Result mapping, driven directly through the hidden hook because the
 * batched path (n > 1) is unreachable from a unit test: xquic hands one
 * Initial per burst during the handshake, so cb_write_mmsg_ex never sees a
 * multi-datagram batch here. "Remaining datagrams are re-offered" is xquic's
 * xqc_path_send_burst_packets contract, verified by the GSO bench parity. */

TEST(transport_send_mapping_partial_would_block_zero_bogus)
{
    fake_transport_t *t;
    mqvpn_client_t *c = make_connecting_client(&t, FAKE_PARTIAL, 1);
    mqvpn_path_info_t info[1];
    int n = 0;
    ASSERT_EQ(mqvpn_client_get_paths(c, info, 1, &n), MQVPN_OK);
    mqvpn_path_handle_t h = info[0].handle;
    /* No single length equals the accepted-prefix sum (10+20=30), so a core
     * that charged the wrong datagram cannot satisfy the bytes_tx assertion
     * by coincidence. */
    uint8_t a[10] = {0}, b[20] = {0}, d[35] = {0}, e[40] = {0}; /* MSan-clean */
    mqvpn_datagram_t bufs[4] = {{a, 10}, {b, 20}, {d, 35}, {e, 40}};
    mqvpn_stats_t st;

    t->partial_k = 2;
    ASSERT_EQ(mqvpn_client_test_transport_send(c, h, bufs, 4), 2);
    ASSERT_EQ(t->datagrams_accepted, 2u);
    ASSERT_EQ(mqvpn_client_get_stats(c, &st), MQVPN_OK);
    ASSERT_EQ(st.bytes_tx, 30u); /* accepted prefix only: 10 + 20 */

    t->mode = FAKE_WOULD_BLOCK;
    ASSERT_EQ(mqvpn_client_test_transport_send(c, h, bufs, 4), MQVPN_TX_WOULD_BLOCK);
    ASSERT_EQ(mqvpn_client_get_stats(c, &st), MQVPN_OK);
    ASSERT_EQ(st.bytes_tx, 30u); /* unchanged */

    t->mode = FAKE_ZERO;
    ASSERT_EQ(mqvpn_client_test_transport_send(c, h, bufs, 1), MQVPN_TX_FAILED);
    ASSERT_EQ(mqvpn_client_test_transport_send(c, h, bufs, 1), MQVPN_TX_FAILED);
    ASSERT_EQ(mock_log_count_containing("send returned 0 (contract violation)"),
              1); /* once */

    t->mode = FAKE_BOGUS_NEGATIVE;
    ASSERT_EQ(mqvpn_client_test_transport_send(c, h, bufs, 1), MQVPN_TX_FAILED);
    ASSERT_EQ(mock_log_count_containing("send returned 0 (contract violation)"),
              1); /* no new log */

    /* detached slot: refused before the transport is called */
    unsigned calls = t->send_calls;
    ASSERT_EQ(mqvpn_client_drop_path(c, h), MQVPN_OK);
    ASSERT_EQ(mqvpn_client_test_transport_send(c, h, bufs, 1), MQVPN_TX_FAILED);
    ASSERT_EQ(t->send_calls, calls);
    mqvpn_client_destroy(c);
}

/* A failing path does not flood the log: path_transport_send reports a
 * failure, then only counts until PATH_SEND_FAIL_LOG_INTERVAL_US (10 s) has
 * passed on the client's clock. The failing slot has an attached sibling, as
 * in failed_with_sibling_attached_is_eagain_not_close; *h is the failing one. */
static mqvpn_client_t *
make_failing_path_client(fake_transport_t **t, mqvpn_path_handle_t *h)
{
    mqvpn_client_t *c = make_clocked_connecting_client(t, FAKE_FAILED);
    mqvpn_path_info_t info[1];
    int n = 0;
    ASSERT_EQ(mqvpn_client_get_paths(c, info, 1, &n), MQVPN_OK);
    *h = info[0].handle;
    ASSERT_NE(add_fake_path(c, NULL, NULL), (mqvpn_path_handle_t)-1);
    return c;
}

static void
fail_sends(mqvpn_client_t *c, mqvpn_path_handle_t h, int n)
{
    uint8_t a[10] = {0};
    mqvpn_datagram_t d = {a, sizeof(a)};
    for (int i = 0; i < n; i++)
        ASSERT_EQ(mqvpn_client_test_transport_send(c, h, &d, 1), MQVPN_TX_FAILED);
}

TEST(send_failures_log_is_bounded)
{
    fake_transport_t *t;
    mqvpn_path_handle_t h;
    mqvpn_client_t *c = make_failing_path_client(&t, &h);
    fail_sends(c, h, 1000); /* all at one clock value */
    ASSERT_EQ(mock_log_count_containing("send failed"), 1);
    /* at ERROR, like the xquic line it replaces: a client that logs errors
     * only must still see that a path cannot send */
    int at_error = 0;
    for (int i = 0; i < g_log_n; i++)
        if (g_log_levels[i] == MQVPN_LOG_ERROR && strstr(g_log_lines[i], "send failed"))
            at_error++;
    ASSERT_EQ(at_error, 1);
    mqvpn_client_destroy(c);
}

TEST(send_failure_is_reported_again_after_the_interval)
{
    fake_transport_t *t;
    mqvpn_path_handle_t h;
    mqvpn_client_t *c = make_failing_path_client(&t, &h);
    fail_sends(c, h, 1000);
    g_recovery_fake_now_us += 11 * 1000000ULL;
    fail_sends(c, h, 1);
    ASSERT_EQ(mock_log_count_containing("send failed"), 2);
    ASSERT_EQ(mock_log_count_containing("999 more since the last report"), 1);
    mqvpn_client_destroy(c);
}

TEST(xquic_send_error_lines_are_not_forwarded)
{
    fake_transport_t *t;
    mqvpn_path_handle_t h;
    mqvpn_client_t *c = make_failing_path_client(&t, &h);
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);
    mqvpn_client_tick(c);
    ASSERT_EQ(mqvpn_client_disconnect(c), MQVPN_OK);
    ASSERT_EQ(t->send_calls, 2u); /* the Initial and the CLOSE both failed on it */
    ASSERT_EQ(mock_log_count_containing("error send mmsg") +
                  mock_log_count_containing("write_socket error"),
              0);
    /* Nor any other xquic ERROR line: a reworded one in a newer xquic would
     * pass the two strstr checks above and flood the log again. */
    int xquic_errors = 0;
    for (int i = 0; i < g_log_n; i++)
        if (g_log_levels[i] == MQVPN_LOG_ERROR &&
            strncmp(g_log_lines[i], "[xquic]", 7) == 0)
            xquic_errors++;
    ASSERT_EQ(xquic_errors, 0);
    ASSERT_NE(mock_log_count_containing("send failed"), 0); /* still visible */
    mqvpn_client_destroy(c);
}

/* ── What status.get reports as negotiated (mqvpn_client_get_negotiated) ── */

TEST(negotiated_unknown_before_tunnel)
{
    fake_transport_t *t;
    mqvpn_client_t *c = make_connecting_client(&t, FAKE_ACCEPT_ALL, 1);
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);
    mqvpn_negotiated_t n;
    memset(&n, 0xAB, sizeof(n));
    ASSERT_EQ(mqvpn_client_get_negotiated(c, &n), 0);
    ASSERT_EQ(n.valid, 0);
    ASSERT_EQ(mqvpn_client_get_negotiated(NULL, &n), -1);
    ASSERT_EQ(mqvpn_client_get_negotiated(c, NULL), -1);
    mqvpn_client_destroy(c);
}

/* A client through a real connect() (it holds the Reorder engine only when
 * reorder_on), its deciding 200 scanned with or without the mqvpn-reorder
 * echo, then moved to TUNNEL_READY by way of AUTHENTICATING
 * (CONNECTING -> TUNNEL_READY is not a valid transition). */
static mqvpn_client_t *
tunnel_ready_client(int reorder_on, int echo)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    if (reorder_on) mqvpn_config_set_reorder_enabled(cfg, MQVPN_REORDER_ON);
    fake_transport_t *t;
    mqvpn_client_t *c = make_connecting_client_cfg(cfg, &t, FAKE_ACCEPT_ALL, 1);
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);
    const char *names[] = {":status", MQVPN_REORDER_HDR_NAME};
    const char *values[] = {"200", MQVPN_REORDER_HDR_VALUE};
    ASSERT_EQ(mqvpn_client_test_scan_headers(c, names, values, echo ? 2 : 1), 0);
    ASSERT_EQ(mqvpn_client_test_force_state(c, MQVPN_STATE_AUTHENTICATING), 0);
    ASSERT_EQ(mqvpn_client_test_force_state(c, MQVPN_STATE_TUNNEL_READY), 0);
    return c;
}

TEST(negotiated_reorder_refused)
{
    mqvpn_client_t *c = tunnel_ready_client(1, 0);
    mqvpn_negotiated_t n;
    ASSERT_EQ(mqvpn_client_get_negotiated(c, &n), 0);
    ASSERT_EQ(n.valid, 1);
    ASSERT_EQ(n.reorder, MQVPN_NEG_REFUSED);
    ASSERT_EQ(n.hybrid, MQVPN_NEG_OFF); /* no [Hybrid]: no lane */
    mqvpn_client_destroy(c);
}

TEST(negotiated_reorder_on)
{
    mqvpn_client_t *c = tunnel_ready_client(1, 1);
    mqvpn_negotiated_t n;
    ASSERT_EQ(mqvpn_client_get_negotiated(c, &n), 0);
    ASSERT_EQ(n.valid, 1);
    ASSERT_EQ(n.reorder, MQVPN_NEG_ON);
    mqvpn_client_destroy(c);
}

TEST(negotiated_reorder_off_when_not_requested)
{
    mqvpn_client_t *c = tunnel_ready_client(0, 0);
    mqvpn_negotiated_t n;
    ASSERT_EQ(mqvpn_client_get_negotiated(c, &n), 0);
    ASSERT_EQ(n.valid, 1);
    ASSERT_EQ(n.reorder, MQVPN_NEG_OFF);
    mqvpn_client_destroy(c);
}

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
TEST(tcp_501_latches_refused)
{
    fake_transport_t *t;
    mqvpn_client_t *c = make_connecting_client(&t, FAKE_ACCEPT_ALL, 1);
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);
    /* a flow refused for another reason says nothing about the server */
    mqvpn_client_test_tcp_note_status(c, 403);
    mqvpn_client_test_tcp_note_status(c, 503);
    ASSERT_EQ(mqvpn_client_test_conn_tcp_refused(c), 0);
    ASSERT_EQ(mock_log_count_containing("does not serve TCP boost"), 0);
    mqvpn_client_test_tcp_note_status(c, 501);
    ASSERT_EQ(mqvpn_client_test_conn_tcp_refused(c), 1);
    mqvpn_client_test_tcp_note_status(c, 501);
    ASSERT_EQ(mqvpn_client_test_conn_tcp_refused(c), 1);
    ASSERT_EQ(mock_log_count_containing("does not serve TCP boost"), 1);
    mqvpn_client_destroy(c);
}
#endif

/* ── Redundant mode: client send path ── */

#include <xquic/xqc_http3.h>
#include "redundant_tx.h"

#define RT_STREAM_ID 4 /* masque_stream_id the fixture installs */
#define RT_MAX_CALLS 20000

typedef struct {
    int n;
    uint64_t path[8];
    uint8_t frame[8][2048];
    size_t frame_len[8];
    int ret[8]; /* result per call index; beyond the table: ret_default */
    int ret_default;
    uint64_t next_id;
    uint64_t last_path;
    int total_calls;
} rt_stub_t;

static int
rt_send(void *ud, uint64_t path, const uint8_t *frame, size_t len, uint64_t *id)
{
    rt_stub_t *s = (rt_stub_t *)ud;
    int i = s->total_calls++;
    s->last_path = path;
    if (s->n < 8) {
        s->path[s->n] = path;
        s->frame_len[s->n] = len < 2048 ? len : 2048;
        memcpy(s->frame[s->n], frame, s->frame_len[s->n]);
        s->n++;
    }
    int r = i < 8 && s->ret[i] ? s->ret[i] : s->ret_default;
    if (r >= 0) *id = s->next_id++;
    return r;
}

static void
rt_stub_init(rt_stub_t *s, uint64_t first_id)
{
    memset(s, 0, sizeof(*s));
    s->next_id = first_id;
}

static int
rt_count_path(const rt_stub_t *s, uint64_t path)
{
    int k = 0;
    for (int i = 0; i < s->n; i++)
        if (s->path[i] == path) k++;
    return k;
}

/* IPv4 UDP packet of `len` bytes, dst port `dport`, fixed 5-tuple otherwise. */
static void
rt_udp_pkt(uint8_t *p, size_t len, uint16_t dport)
{
    memset(p, 0, len);
    p[0] = 0x45;
    p[2] = (uint8_t)(len >> 8);
    p[3] = (uint8_t)len;
    p[8] = 64;
    p[9] = 17;
    p[12] = 10;
    p[13] = 0;
    p[14] = 0;
    p[15] = 2;
    p[16] = 10;
    p[17] = 0;
    p[18] = 0;
    p[19] = 1;
    p[20] = 0x30;
    p[21] = 0x39;
    p[22] = (uint8_t)(dport >> 8);
    p[23] = (uint8_t)dport;
    p[24] = (uint8_t)((len - 20) >> 8);
    p[25] = (uint8_t)(len - 20);
}

/* A fixed clock: however long a test takes, no redundant copy looks queued. */
static uint64_t
rt_clock(void *ctx)
{
    (void)ctx;
    return 10000000;
}

static mqvpn_client_t *
rt_client(const uint16_t *ports, size_t n_ports, int reorder, int reorder_peer)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "1.2.3.4", 443);
    mqvpn_config_set_clock(cfg, rt_clock, NULL);
    ASSERT_EQ(mqvpn_config_set_redundant(cfg, 1, ports, n_ports), MQVPN_OK);
    if (reorder) mqvpn_config_set_reorder_enabled(cfg, MQVPN_REORDER_ON);
    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = dummy_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;
    cbs.state_changed = mock_state_changed;
    cbs.path_event = mock_path_event;
    mqvpn_client_t *c = mqvpn_client_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    ASSERT_NOT_NULL(c);
    ASSERT_EQ(mqvpn_client_test_redundant_fixture(c, 2, 1400, reorder_peer), 0);
    return c;
}

/* A datagram MSS change while the tunnel is up (PMTUD) keeps the reorder
 * header out of the TUN MTU, like the MTU set when the tunnel came up. */
TEST(mss_update_reserves_reorder_header)
{
    int mtu[2][2]; /* [reorder configured][peer supports it] */
    for (int cfg_on = 0; cfg_on < 2; cfg_on++) {
        for (int peer = 0; peer < 2; peer++) {
            mqvpn_config_t *cfg = mqvpn_config_new();
            mqvpn_config_set_server(cfg, "1.2.3.4", 443);
            if (cfg_on) mqvpn_config_set_reorder_enabled(cfg, MQVPN_REORDER_ON);
            mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
            cbs.tun_output = dummy_tun_output;
            cbs.tunnel_config_ready = dummy_config_ready;
            mqvpn_client_t *c = mqvpn_client_new(cfg, &cbs, NULL);
            mqvpn_config_free(cfg);
            ASSERT_NOT_NULL(c);
            mtu[cfg_on][peer] = mqvpn_client_test_mss_updated(c, 1400, peer);
            mqvpn_client_destroy(c);
        }
    }
    ASSERT_EQ(mtu[0][0] > 1300, 1);
    ASSERT_EQ(mtu[0][1], mtu[0][0]); /* not configured: no header */
    ASSERT_EQ(mtu[1][0], mtu[0][0]); /* not negotiated: no header */
    ASSERT_EQ(mtu[1][1], mtu[0][0] - MQVPN_REORDER_HDR_LEN);
}

static void
rt_done(mqvpn_client_t *c)
{
    ASSERT_EQ(mqvpn_client_test_conn_free(c), 0);
    mqvpn_client_destroy(c);
}

static uint64_t
rt_stat(mqvpn_client_t *c, int which)
{
    mqvpn_stats_t st;
    memset(&st, 0, sizeof(st));
    st.struct_size = sizeof(st);
    ASSERT_EQ(mqvpn_client_get_stats(c, &st), MQVPN_OK);
    return which == 0 ? st.dgram_sent : which == 1 ? st.dgram_acked : st.dgram_lost;
}

TEST(redundant_send_every_path)
{
    mqvpn_client_t *c = rt_client(NULL, 0, 0, 0);
    rt_stub_t s;
    rt_stub_init(&s, 10);
    uint8_t pkt[100];
    rt_udp_pkt(pkt, sizeof(pkt), 5000);
    ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), rt_send, &s),
              MQVPN_OK);
    ASSERT_EQ(s.n, 2);
    ASSERT_EQ(rt_count_path(&s, 100), 1);
    ASSERT_EQ(rt_count_path(&s, 101), 1);
    ASSERT_EQ(rt_stat(c, 0), 1);
    rt_done(c);
}

TEST(redundant_send_eagain_all_paths)
{
    mqvpn_client_t *c = rt_client(NULL, 0, 0, 0);
    rt_stub_t s;
    rt_stub_init(&s, 10);
    s.ret_default = -XQC_EAGAIN;
    uint8_t pkt[100];
    rt_udp_pkt(pkt, sizeof(pkt), 5000);
    ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), rt_send, &s),
              MQVPN_ERR_AGAIN);
    ASSERT_EQ(s.n, 2);
    ASSERT_EQ(rt_stat(c, 0), 0);
    rt_done(c);
}

/* With the datagram queue, copies refused on every path go to the ordinary
 * send, which queues the packet: no backpressure stop, so other flows keep
 * going. */
TEST(redundant_send_eagain_all_paths_queues)
{
    mqvpn_client_t *c = rt_client(NULL, 0, 0, 0);
    ASSERT_EQ(mqvpn_client_test_set_dgram_fq(c, 1), 0);
    rt_stub_t s;
    rt_stub_init(&s, 10);
    s.ret_default = -XQC_EAGAIN;
    uint8_t pkt[100];
    rt_udp_pkt(pkt, sizeof(pkt), 5000);
    ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), rt_send, &s),
              MQVPN_OK);
    /* both copies, the ordinary send, then the queue's drain retrying it */
    ASSERT_EQ(s.n, 4);
    ASSERT_EQ(s.path[2], UINT64_MAX);
    ASSERT_EQ(s.path[3], UINT64_MAX);
    ASSERT_EQ(rt_stat(c, 0), 0);
    /* not latched: the next packet is taken too */
    rt_udp_pkt(pkt, sizeof(pkt), 5001);
    ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), rt_send, &s),
              MQVPN_OK);
    ASSERT_EQ(mqvpn_client_test_dgram_fq_dropped(c), 0);
    rt_done(c);
}

TEST(redundant_send_partial_eagain)
{
    mqvpn_client_t *c = rt_client(NULL, 0, 0, 0);
    rt_stub_t s;
    rt_stub_init(&s, 10);
    s.ret[1] = -XQC_EAGAIN;
    uint8_t pkt[100];
    rt_udp_pkt(pkt, sizeof(pkt), 5000);
    ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), rt_send, &s),
              MQVPN_OK);
    ASSERT_EQ(rt_stat(c, 0), 1);
    rt_done(c);
}

TEST(redundant_send_hard_errors_fall_back)
{
    mqvpn_client_t *c = rt_client(NULL, 0, 0, 0);
    rt_stub_t s;
    rt_stub_init(&s, 10);
    s.ret[0] = s.ret[1] = -XQC_EMP_PATH_NOT_FOUND;
    uint8_t pkt[100];
    rt_udp_pkt(pkt, sizeof(pkt), 5000);
    ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), rt_send, &s),
              MQVPN_OK);
    ASSERT_EQ(s.n, 3);
    ASSERT_EQ(s.path[2], UINT64_MAX);
    ASSERT_EQ(rt_stat(c, 0), 1);
    rt_done(c);
}

TEST(redundant_send_mixed_error_eagain)
{
    mqvpn_client_t *c = rt_client(NULL, 0, 0, 0);
    rt_stub_t s;
    rt_stub_init(&s, 10);
    s.ret[0] = -XQC_EMP_PATH_NOT_FOUND;
    s.ret[1] = -XQC_EAGAIN;
    uint8_t pkt[100];
    rt_udp_pkt(pkt, sizeof(pkt), 5000);
    ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), rt_send, &s),
              MQVPN_ERR_AGAIN);
    ASSERT_EQ(s.n, 2);
    ASSERT_EQ(rt_count_path(&s, UINT64_MAX), 0);
    ASSERT_EQ(rt_stat(c, 0), 0);
    rt_done(c);
}

TEST(redundant_overload_sends_once)
{
    mqvpn_client_t *c = rt_client(NULL, 0, 0, 0);
    mqvpn_redundant_tx_t *t = mqvpn_client_test_redundant_tx(c);
    ASSERT_NOT_NULL(t);
    int u[2] = {0, 1}, entered = 0;
    /* every path short; 250 pps, enough copies per window to be judged */
    for (uint64_t ms = 4; ms <= 4000 && !entered; ms += 4) {
        uint64_t ids[2] = {1000000 + 2 * ms, 1000001 + 2 * ms};
        mqvpn_redundant_tx_commit(t, ids, u, 2, ms * 1000, 1400);
        if (ms % 100 == 0)
            entered = mqvpn_redundant_tx_update_mode(t, u, 2, ms * 1000) > 0;
    }
    ASSERT_EQ(entered, 1);
    int o0 = mqvpn_client_test_redundant_outstanding(c, 0);
    int o1 = mqvpn_client_test_redundant_outstanding(c, 1);
    rt_stub_t s;
    rt_stub_init(&s, 10);
    uint8_t pkt[100];
    rt_udp_pkt(pkt, sizeof(pkt), 5000);
    ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), rt_send, &s),
              MQVPN_OK);
    ASSERT_EQ(s.n, 1);
    ASSERT_EQ(s.path[0], UINT64_MAX); /* one ordinary send */
    ASSERT_EQ(rt_stat(c, 0), 1);
    ASSERT_EQ(mqvpn_client_test_redundant_outstanding(c, 0), o0); /* not tracked */
    ASSERT_EQ(mqvpn_client_test_redundant_outstanding(c, 1), o1);
    rt_done(c);
}

TEST(redundant_counters_per_original)
{
    mqvpn_client_t *c = rt_client(NULL, 0, 0, 0);
    rt_stub_t s;
    rt_stub_init(&s, 10);
    uint8_t pkt[100];
    rt_udp_pkt(pkt, sizeof(pkt), 5000);
    ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), rt_send, &s),
              MQVPN_OK); /* ids 10, 11 */
    mqvpn_client_test_dgram_notify(c, 10, 1);
    ASSERT_EQ(rt_stat(c, 1), 1);
    mqvpn_client_test_dgram_notify(c, 11, 1);
    ASSERT_EQ(rt_stat(c, 1), 1);

    ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), rt_send, &s),
              MQVPN_OK); /* ids 12, 13 */
    mqvpn_client_test_dgram_notify(c, 12, 0);
    ASSERT_EQ(rt_stat(c, 2), 0);
    mqvpn_client_test_dgram_notify(c, 13, 0);
    ASSERT_EQ(rt_stat(c, 2), 1);
    /* An untracked id is an ordinary datagram: counts as before. */
    mqvpn_client_test_dgram_notify(c, 999, 0);
    ASSERT_EQ(rt_stat(c, 2), 2);
    rt_done(c);
}

TEST(redundant_slot_reuse_old_notifications)
{
    mqvpn_client_t *c = rt_client(NULL, 0, 0, 0);
    rt_stub_t s;
    rt_stub_init(&s, 10);
    uint8_t pkt[100];
    rt_udp_pkt(pkt, sizeof(pkt), 5000);
    ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), rt_send, &s),
              MQVPN_OK); /* 10 on slot 0, 11 on slot 1 */
    ASSERT_EQ(mqvpn_client_test_redundant_outstanding(c, 1), 1);

    mqvpn_client_test_set_slot(c, 1, 1, 200); /* slot 1 reused */
    rt_stub_init(&s, 20);
    ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), rt_send, &s),
              MQVPN_OK); /* 20 on 100, 21 on 200 */
    ASSERT_EQ(s.n, 2);
    ASSERT_EQ(rt_count_path(&s, 100), 1);
    ASSERT_EQ(rt_count_path(&s, 200), 1);
    ASSERT_EQ(mqvpn_client_test_redundant_outstanding(c, 1), 1);

    mqvpn_client_test_dgram_notify(c, 11, 0);
    ASSERT_EQ(rt_stat(c, 2), 0);
    ASSERT_EQ(mqvpn_client_test_redundant_outstanding(c, 1), 1);
    mqvpn_client_test_dgram_notify(c, 10, 0);
    ASSERT_EQ(rt_stat(c, 2), 1);
    rt_done(c);
}

TEST(redundant_non_matching_untouched)
{
    uint16_t ports[] = {4200};
    mqvpn_client_t *c = rt_client(ports, 1, 0, 0);
    rt_stub_t s;
    rt_stub_init(&s, 10);
    uint8_t pkt[100];
    rt_udp_pkt(pkt, sizeof(pkt), 53);
    ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), rt_send, &s),
              MQVPN_OK);
    ASSERT_EQ(s.n, 1);
    ASSERT_EQ(s.path[0], UINT64_MAX);
    ASSERT_EQ(rt_stat(c, 0), 1);
    rt_done(c);
}

TEST(redundant_tables_full_fall_back)
{
    mqvpn_client_t *c = rt_client(NULL, 0, 0, 0);
    rt_stub_t s;
    rt_stub_init(&s, 1);
    uint8_t pkt[100];
    rt_udp_pkt(pkt, sizeof(pkt), 5000);
    /* Copies are never notified, so they stay tracked until the copy table
     * fills at 16384 ids. */
    uint64_t sent = 0;
    while (s.next_id <= 16384) {
        ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), rt_send, &s),
                  MQVPN_OK);
        sent++;
        ASSERT_EQ(rt_stat(c, 0), sent);
    }
    int before = s.total_calls;
    ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), rt_send, &s),
              MQVPN_OK);
    ASSERT_EQ(s.total_calls, before + 1);
    ASSERT_EQ(s.last_path, UINT64_MAX);
    ASSERT_EQ(rt_stat(c, 0), sent + 1);
    rt_done(c);
}

/* A packet takes its reorder sequence when it leaves the datagram queue: the
 * ones the full queue dropped leave no gap. */
typedef struct {
    int refuse, n, in_order;
    uint64_t next;
} seq_rec_t;

static int
seq_send(void *ud, uint64_t path, const uint8_t *frame, size_t len, uint64_t *id)
{
    seq_rec_t *r = ud;
    uint8_t flags = 0;
    uint64_t seq = UINT64_MAX;
    (void)path;
    if (r->refuse) return -XQC_EAGAIN;
    /* quarter stream ID 1 and context ID 2: one byte each */
    mqvpn_reorder_wire_decode(frame + 2, len - 2, &flags, &seq);
    if (frame[1] != MQVPN_CTX_REORDER || seq != r->next) r->in_order = 0;
    r->next = seq + 1;
    r->n++;
    *id = (uint64_t)r->n;
    return 0;
}

TEST(dgram_queue_drops_leave_no_reorder_gap)
{
    uint16_t ports[] = {4200};
    mqvpn_client_t *c = rt_client(ports, 1, 1, 1);
    ASSERT_EQ(mqvpn_client_test_set_dgram_fq(c, 1), 0);
    uint8_t pkt[1000];
    rt_udp_pkt(pkt, sizeof(pkt), 4201);
    seq_rec_t r = {.in_order = 1};
    for (int k = 0; k < 5; k++)
        ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), seq_send, &r),
                  MQVPN_OK);
    r.refuse = 1;
    for (int k = 0; k < 400; k++)
        ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), seq_send, &r),
                  MQVPN_OK);
    int64_t dropped = mqvpn_client_test_dgram_fq_dropped(c);
    ASSERT_EQ(dropped > 0 && dropped < 400, 1);
    r.refuse = 0;
    ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, sizeof(pkt), seq_send, &r),
              MQVPN_OK);
    dropped = mqvpn_client_test_dgram_fq_dropped(c);
    ASSERT_EQ(r.n, 5 + 400 + 1 - (int)dropped);
    ASSERT_EQ(r.in_order, 1);
    rt_done(c);
}

TEST(set_server_addr_learns_dialed_address)
{
    /* The classifier keeps TCP to the dialed address on the raw lane, and
     * learns it from what set_server_addr is given: either family, and for a
     * DNS64 answer the IPv4 address inside it as well. */
    mqvpn_client_t *c = make_test_client();
    ASSERT_EQ(c != NULL, 1);
    const mqvpn_hybrid_config_t *pol = mqvpn_client_test_hybrid_policy(c);
    struct sockaddr_in6 s6;
    memset(&s6, 0, sizeof(s6));
    s6.sin6_family = AF_INET6;
    s6.sin6_port = htons(443);

    ASSERT_EQ(inet_pton(AF_INET6, "2001:db8::1", &s6.sin6_addr), 1);
    ASSERT_EQ(mqvpn_client_set_server_addr(c, (struct sockaddr *)&s6, sizeof(s6)),
              MQVPN_OK);
    ASSERT_EQ(pol->client_server_addr[1].family, 6);
    ASSERT_EQ(pol->client_server_addr[1].prefix_len, 128);
    ASSERT_EQ(memcmp(pol->client_server_addr[1].net, &s6.sin6_addr, 16), 0);
    ASSERT_EQ(pol->client_server_addr[0].family, 0);

    ASSERT_EQ(inet_pton(AF_INET6, "64:ff9b::c000:201", &s6.sin6_addr), 1);
    ASSERT_EQ(mqvpn_client_set_server_addr(c, (struct sockaddr *)&s6, sizeof(s6)),
              MQVPN_OK);
    ASSERT_EQ(pol->client_server_addr[1].prefix_len, 128);
    ASSERT_EQ(pol->client_server_addr[0].family, 4);
    ASSERT_EQ(pol->client_server_addr[0].prefix_len, 32);
    ASSERT_EQ(memcmp(pol->client_server_addr[0].net, (const uint8_t[]){192, 0, 2, 1}, 4),
              0);

    struct sockaddr_in s4;
    memset(&s4, 0, sizeof(s4));
    s4.sin_family = AF_INET;
    s4.sin_port = htons(443);
    ASSERT_EQ(inet_pton(AF_INET, "192.0.2.7", &s4.sin_addr), 1);
    ASSERT_EQ(mqvpn_client_set_server_addr(c, (struct sockaddr *)&s4, sizeof(s4)),
              MQVPN_OK);
    ASSERT_EQ(pol->client_server_addr[0].family, 4);
    ASSERT_EQ(memcmp(pol->client_server_addr[0].net, &s4.sin_addr, 4), 0);
    ASSERT_EQ(pol->client_server_addr[1].family, 0);
    mqvpn_client_destroy(c);
}

TEST(set_server_addr_reads_only_what_it_is_given)
{
    /* Exact-size heap buffers, so ASan sees any read past addrlen. A length
     * too short for an IP sockaddr is refused before anything is read or
     * changed; exact-size IPv4 and IPv6 sockaddrs are accepted and learned. */
    mqvpn_client_t *c = make_test_client();
    ASSERT_EQ(c != NULL, 1);
    const mqvpn_hybrid_config_t *pol = mqvpn_client_test_hybrid_policy(c);

    struct sockaddr_in *s4 = calloc(1, sizeof(*s4));
    ASSERT_EQ(s4 != NULL, 1);
    s4->sin_family = AF_INET;
    ASSERT_EQ(inet_pton(AF_INET, "192.0.2.7", &s4->sin_addr), 1);
    ASSERT_EQ(mqvpn_client_set_server_addr(c, (struct sockaddr *)s4, sizeof(*s4)),
              MQVPN_OK);
    ASSERT_EQ(pol->client_server_addr[0].family, 4);

    uint8_t *one = malloc(1);
    ASSERT_EQ(one != NULL, 1);
    one[0] = 0;
    ASSERT_EQ(mqvpn_client_set_server_addr(c, (struct sockaddr *)one, 1),
              MQVPN_ERR_INVALID_ARG);
    ASSERT_EQ(pol->client_server_addr[0].family, 4); /* unchanged */
    ASSERT_EQ(memcmp(pol->client_server_addr[0].net, &s4->sin_addr, 4), 0);
    ASSERT_EQ(mqvpn_client_set_server_addr(c, NULL, sizeof(*s4)), MQVPN_ERR_INVALID_ARG);

    struct sockaddr_in6 *s6 = calloc(1, sizeof(*s6));
    ASSERT_EQ(s6 != NULL, 1);
    s6->sin6_family = AF_INET6;
    ASSERT_EQ(inet_pton(AF_INET6, "2001:db8::7", &s6->sin6_addr), 1);
    ASSERT_EQ(mqvpn_client_set_server_addr(c, (struct sockaddr *)s6, sizeof(*s6)),
              MQVPN_OK);
    ASSERT_EQ(pol->client_server_addr[1].family, 6);
    ASSERT_EQ(pol->client_server_addr[0].family, 0);

    free(one);
    free(s4);
    free(s6);
    mqvpn_client_destroy(c);
}

/* A queued stamped frame that falls back to RAW is sent as the frame a plain
 * packet would have had, whatever the quarter stream ID's length. */
TEST(frame_raw_fallback_matches_plain_frame)
{
    static const uint64_t streams[] = {RT_STREAM_ID, 1ULL << 61};
    uint8_t pkt[200];
    rt_udp_pkt(pkt, sizeof(pkt), 4200);
    for (size_t k = 0; k < 2; k++) {
        uint8_t hdr[MQVPN_REORDER_HDR_LEN] = {1, 2, 3, 4, 5, 6, 7};
        uint8_t stamped[2048], plain[2048];
        size_t sw = 0, pw = 0;
        ASSERT_EQ(mqvpn_dgram_frame(stamped, sizeof(stamped), streams[k],
                                    MQVPN_CTX_REORDER, hdr, sizeof(hdr), pkt, sizeof(pkt),
                                    &sw),
                  XQC_OK);
        ASSERT_EQ(mqvpn_dgram_frame(plain, sizeof(plain), streams[k], MQVPN_CTX_IP, NULL,
                                    0, pkt, sizeof(pkt), &pw),
                  XQC_OK);
        size_t off = sw - sizeof(pkt) - sizeof(hdr);
        mqvpn_reorder_config_t cfg;
        mqvpn_reorder_config_default(&cfg);
        cfg.mode = MQVPN_REORDER_ON;
        mqvpn_reorder_tx_peek_t peek = {0};
        uint8_t *out = NULL;
        size_t out_len = 0;
        ASSERT_EQ(mqvpn_rgate_restamp(NULL, 1, cfg.mode, stamped, sw, off, 1, 1400, &peek,
                                      &out, &out_len),
                  MQVPN_RGATE_RAW);
        ASSERT_EQ(out_len, pw);
        ASSERT_EQ(memcmp(out, plain, pw), 0);
    }
}


/* ── Redundant mode: sequence numbers on Context ID 4 ── */

#define DD_MAX 1100

/* Every offer to xquic, accepted or not. */
typedef struct {
    int n, accepted;
    int refuse;           /* every send is EAGAIN */
    int refuse_n;         /* the next refuse_n sends are EAGAIN */
    uint64_t refuse_mask; /* send number i (from 0) is EAGAIN when bit i is set */
    int hard_pinned;      /* a send pinned to a path fails for good */
    int hard_all;         /* every send fails for good */
    int ok[DD_MAX];
    uint64_t path[DD_MAX];
    size_t len[DD_MAX];
    uint8_t frame[DD_MAX][1500];
    int icmp_n;
    uint8_t icmp[128];
} dd_rec_t;

static int
dd_send(void *ud, uint64_t path, const uint8_t *frame, size_t len, uint64_t *id)
{
    dd_rec_t *r = ud;
    int i = r->n++;
    int ok = !(r->refuse || r->refuse_n > 0 || (i < 64 && ((r->refuse_mask >> i) & 1)));
    if (r->refuse_n > 0) r->refuse_n--;
    if (i < DD_MAX) {
        r->path[i] = path;
        r->len[i] = len < 1500 ? len : 1500;
        memcpy(r->frame[i], frame, r->len[i]);
        r->ok[i] = ok;
    }
    if (!ok) return -XQC_EAGAIN;
    if (r->hard_all) {
        if (i < DD_MAX) r->ok[i] = 0;
        return -XQC_EMP_PATH_NOT_FOUND;
    }
    if (r->hard_pinned && path != UINT64_MAX) {
        if (i < DD_MAX) r->ok[i] = 0;
        return -XQC_EMP_PATH_NOT_FOUND;
    }
    r->accepted++;
    *id = (uint64_t)i + 1;
    return 0;
}

static void
dd_tun_output(const uint8_t *p, size_t l, void *u)
{
    dd_rec_t *r = u;
    r->icmp_n++;
    memcpy(r->icmp, p, l < sizeof(r->icmp) ? l : sizeof(r->icmp));
}

/* A redundant-mode client (every UDP packet) with two paths, MSS 1400 and
 * the datagram queue; dedup is on when the peer echoed it. */
static mqvpn_client_t *
dd_client_mss(int dedup_peer, dd_rec_t *rec, size_t dgram_mss)
{
    g_log_n = 0;
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "1.2.3.4", 443);
    mqvpn_config_set_clock(cfg, rt_clock, NULL);
    ASSERT_EQ(mqvpn_config_set_redundant(cfg, 1, NULL, 0), MQVPN_OK);
    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = dd_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;
    cbs.state_changed = mock_state_changed;
    cbs.path_event = mock_path_event;
    cbs.log = mock_log;
    mqvpn_client_t *c = mqvpn_client_new(cfg, &cbs, rec);
    mqvpn_config_free(cfg);
    ASSERT_NOT_NULL(c);
    ASSERT_EQ(mqvpn_client_test_redundant_fixture(c, 2, dgram_mss, 0), 0);
    ASSERT_EQ(mqvpn_client_test_set_dgram_fq(c, 1), 0);
    if (dedup_peer) ASSERT_EQ(mqvpn_client_test_set_dedup(c, 1), 0);
    return c;
}

static mqvpn_client_t *
dd_client(int dedup_peer, dd_rec_t *rec)
{
    return dd_client_mss(dedup_peer, rec, 1400);
}

#define DD_OFF_LOG "dedup off for this connection: no room for its header"

static uint32_t
dd_seq_of(const uint8_t *frame)
{
    return ((uint32_t)frame[2] << 24) | ((uint32_t)frame[3] << 16) |
           ((uint32_t)frame[4] << 8) | frame[5];
}

/* [qsid 1][ctx 4][seq32][pkt] */
static void
dd_expect_stamped(const uint8_t *frame, size_t len, uint32_t seq, const uint8_t *pkt,
                  size_t pkt_len)
{
    ASSERT_EQ(len, pkt_len + 6);
    ASSERT_EQ(frame[0], 1);
    ASSERT_EQ(frame[1], MQVPN_CTX_DEDUP);
    ASSERT_EQ(dd_seq_of(frame), seq);
    ASSERT_EQ(memcmp(frame + 6, pkt, pkt_len), 0);
}

/* [qsid 1][ctx 0][pkt] */
static void
dd_expect_plain(const uint8_t *frame, size_t len, const uint8_t *pkt, size_t pkt_len)
{
    ASSERT_EQ(len, pkt_len + 2);
    ASSERT_EQ(frame[0], 1);
    ASSERT_EQ(frame[1], MQVPN_CTX_IP);
    ASSERT_EQ(memcmp(frame + 2, pkt, pkt_len), 0);
}

static int
dd_send_pkt(mqvpn_client_t *c, dd_rec_t *r, uint8_t *pkt, size_t len, uint16_t dport,
            uint8_t tag)
{
    rt_udp_pkt(pkt, len, dport);
    pkt[len - 1] = tag; /* tell packets apart */
    uint32_t sum = 0;   /* a valid header checksum, so an ICMP error may quote it */
    for (int i = 0; i < 20; i += 2)
        sum += ((uint32_t)pkt[i] << 8) | pkt[i + 1];
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    pkt[10] = (uint8_t)(~sum >> 8);
    pkt[11] = (uint8_t)~sum;
    return mqvpn_client_test_redundant_send(c, pkt, len, dd_send, r);
}

static void
dd_done(mqvpn_client_t *c, dd_rec_t *r)
{
    rt_done(c);
    free(r);
}

TEST(dedup_copies_share_seq)
{
    dd_rec_t *r = calloc(1, sizeof(*r));
    mqvpn_client_t *c = dd_client(1, r);
    ASSERT_EQ(mqvpn_client_test_dedup_active(c), 1);
    uint8_t pkt[100];
    for (int k = 0; k < 3; k++) {
        ASSERT_EQ(dd_send_pkt(c, r, pkt, sizeof(pkt), 5000, (uint8_t)k), MQVPN_OK);
        ASSERT_EQ(r->n, 2 * (k + 1));
        for (int i = 0; i < 2; i++) {
            int at = 2 * k + i;
            ASSERT_EQ(r->path[at], (uint64_t)(100 + i));
            dd_expect_stamped(r->frame[at], r->len[at], (uint32_t)k, pkt, sizeof(pkt));
        }
    }
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 3);
    dd_done(c, r);
}

TEST(dedup_off_without_peer)
{
    dd_rec_t *r = calloc(1, sizeof(*r));
    mqvpn_client_t *c = dd_client(0, r);
    ASSERT_EQ(mqvpn_client_test_dedup_active(c), 0);
    uint8_t pkt[100];
    for (int k = 0; k < 2; k++) {
        ASSERT_EQ(dd_send_pkt(c, r, pkt, sizeof(pkt), 5000, (uint8_t)k), MQVPN_OK);
        for (int i = 0; i < 2; i++)
            dd_expect_plain(r->frame[2 * k + i], r->len[2 * k + i], pkt, sizeof(pkt));
    }
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 0);
    dd_done(c, r);
}

TEST(dedup_partial_accept_commits_once)
{
    dd_rec_t *r = calloc(1, sizeof(*r));
    mqvpn_client_t *c = dd_client(1, r);
    uint8_t pkt[100];
    r->refuse_mask = 1u << 1; /* the copy on the second path is refused */
    ASSERT_EQ(dd_send_pkt(c, r, pkt, sizeof(pkt), 5000, 0), MQVPN_OK);
    ASSERT_EQ(r->n, 2);
    ASSERT_EQ(r->accepted, 1);
    dd_expect_stamped(r->frame[0], r->len[0], 0, pkt, sizeof(pkt));
    dd_expect_stamped(r->frame[1], r->len[1], 0, pkt, sizeof(pkt));
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 1);
    ASSERT_EQ(dd_send_pkt(c, r, pkt, sizeof(pkt), 5000, 1), MQVPN_OK);
    dd_expect_stamped(r->frame[2], r->len[2], 1, pkt, sizeof(pkt));
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 2);
    dd_done(c, r);
}

TEST(dedup_none_accept_then_fallback)
{
    dd_rec_t *r = calloc(1, sizeof(*r));
    mqvpn_client_t *c = dd_client(1, r);
    uint8_t pkt[100];
    r->hard_pinned = 1; /* both pinned copies fail for good */
    ASSERT_EQ(dd_send_pkt(c, r, pkt, sizeof(pkt), 5000, 0), MQVPN_OK);
    ASSERT_EQ(r->n, 3);
    ASSERT_EQ(r->path[2], UINT64_MAX);
    ASSERT_EQ(r->ok[2], 1);
    dd_expect_stamped(r->frame[2], r->len[2], 0, pkt, sizeof(pkt));
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 1);
    ASSERT_EQ(dd_send_pkt(c, r, pkt, sizeof(pkt), 5000, 1), MQVPN_OK);
    dd_expect_stamped(r->frame[5], r->len[5], 1, pkt, sizeof(pkt));
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 2);
    dd_done(c, r);
}

/* Everything refused: two packets wait in the queue and take no number; they
 * take 0 and 1 as they leave. */
TEST(dedup_all_eagain_queued_seq_at_exit)
{
    dd_rec_t *r = calloc(1, sizeof(*r));
    mqvpn_client_t *c = dd_client(1, r);
    uint8_t a[100], b[100];
    r->refuse = 1;
    ASSERT_EQ(dd_send_pkt(c, r, a, sizeof(a), 5000, 0xA1), MQVPN_OK);
    ASSERT_EQ(dd_send_pkt(c, r, b, sizeof(b), 5001, 0xB2), MQVPN_OK);
    ASSERT_EQ(r->accepted, 0);
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 0);
    r->refuse = 0;
    int mark = r->n;
    ASSERT_EQ(mqvpn_client_test_drain(c, dd_send, r), 0);
    ASSERT_EQ(r->n - mark, 2);
    ASSERT_EQ(r->accepted, 2);
    ASSERT_EQ(r->path[mark], UINT64_MAX);
    for (int j = 0; j < 2; j++) {
        const uint8_t *f = r->frame[mark + j];
        const uint8_t *want = f[6 + 99] == 0xA1 ? a : b;
        ASSERT_EQ(f[6 + 99] == 0xA1 || f[6 + 99] == 0xB2, 1);
        dd_expect_stamped(f, r->len[mark + j], (uint32_t)j, want, 100);
    }
    ASSERT_EQ(r->frame[mark][6 + 99] != r->frame[mark + 1][6 + 99], 1);
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 2);
    dd_done(c, r);
}

/* A flow that floods the queue loses packets from it; none of them took a
 * number, so the ones that leave are numbered without a hole. */
TEST(dedup_queue_drop_leaves_no_hole)
{
    dd_rec_t *r = calloc(1, sizeof(*r));
    mqvpn_client_t *c = dd_client(1, r);
    uint8_t pkt[1000];
    r->refuse = 1;
    for (int k = 0; k < 400; k++)
        ASSERT_EQ(dd_send_pkt(c, r, pkt, sizeof(pkt), 5000, (uint8_t)k), MQVPN_OK);
    for (int k = 0; k < 3; k++)
        ASSERT_EQ(dd_send_pkt(c, r, pkt, 200, 5001, (uint8_t)k), MQVPN_OK);
    int64_t dropped = mqvpn_client_test_dgram_fq_dropped(c);
    ASSERT_EQ(dropped > 0 && dropped < 400, 1);
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 0);
    r->refuse = 0;
    int mark = r->n;
    ASSERT_EQ(mqvpn_client_test_drain(c, dd_send, r), 0);
    ASSERT_EQ(r->n < DD_MAX, 1);
    ASSERT_EQ(r->accepted, 403 - (int)dropped);
    for (int j = 0; j < r->accepted; j++) {
        ASSERT_EQ(r->ok[mark + j], 1);
        ASSERT_EQ(r->frame[mark + j][1], MQVPN_CTX_DEDUP);
        ASSERT_EQ(dd_seq_of(r->frame[mark + j]), (uint32_t)j);
    }
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), (uint32_t)r->accepted);
    dd_done(c, r);
}

/* The queue offers the same frame again after each refusal and takes the
 * number once, when xquic accepts. */
TEST(dedup_queue_refused_repeatedly)
{
    dd_rec_t *r = calloc(1, sizeof(*r));
    mqvpn_client_t *c = dd_client(1, r);
    uint8_t pkt[100];
    r->refuse = 1;
    ASSERT_EQ(dd_send_pkt(c, r, pkt, sizeof(pkt), 5000, 7), MQVPN_OK);
    for (int k = 0; k < 3; k++) {
        ASSERT_EQ(mqvpn_client_test_drain(c, dd_send, r), 0);
        ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 0);
    }
    r->refuse = 0;
    ASSERT_EQ(mqvpn_client_test_drain(c, dd_send, r), 0);
    ASSERT_EQ(r->accepted, 1);
    ASSERT_EQ(r->n >= 6, 1);
    for (int i = 1; i < r->n; i++) {
        ASSERT_EQ(r->len[i], r->len[0]);
        ASSERT_EQ(memcmp(r->frame[i], r->frame[0], r->len[0]), 0);
    }
    dd_expect_stamped(r->frame[r->n - 1], r->len[r->n - 1], 0, pkt, sizeof(pkt));
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 1);
    dd_done(c, r);
}

TEST(dedup_overload_single_send_stamped)
{
    dd_rec_t *r = calloc(1, sizeof(*r));
    mqvpn_client_t *c = dd_client(1, r);
    mqvpn_redundant_tx_t *t = mqvpn_client_test_redundant_tx(c);
    ASSERT_NOT_NULL(t);
    int u[2] = {0, 1}, entered = 0;
    for (uint64_t ms = 4; ms <= 4000 && !entered; ms += 4) {
        uint64_t ids[2] = {1000000 + 2 * ms, 1000001 + 2 * ms};
        mqvpn_redundant_tx_commit(t, ids, u, 2, ms * 1000, 1400);
        if (ms % 100 == 0)
            entered = mqvpn_redundant_tx_update_mode(t, u, 2, ms * 1000) > 0;
    }
    ASSERT_EQ(entered, 1);
    uint8_t pkt[100];
    ASSERT_EQ(dd_send_pkt(c, r, pkt, sizeof(pkt), 5000, 0), MQVPN_OK);
    ASSERT_EQ(r->n, 1);
    ASSERT_EQ(r->path[0], UINT64_MAX);
    dd_expect_stamped(r->frame[0], r->len[0], 0, pkt, sizeof(pkt));
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 1);
    dd_done(c, r);
}

/* With dedup the inner packet is at most udp_mss - 4; a larger one is
 * refused with a Packet Too Big that says so. */
TEST(dedup_mtu_edges)
{
    dd_rec_t *r = calloc(1, sizeof(*r));
    mqvpn_client_t *c = dd_client(1, r);
    ASSERT_EQ(mqvpn_client_test_set_addr(c, 4), 0);
    size_t m = xqc_h3_ext_masque_udp_mss(1400, RT_STREAM_ID, MQVPN_CTX_IP);
    uint8_t pkt[1500];
    ASSERT_EQ(dd_send_pkt(c, r, pkt, m - 4, 5000, 1), MQVPN_OK);
    ASSERT_EQ(r->n, 2);
    ASSERT_EQ(r->icmp_n, 0);
    dd_expect_stamped(r->frame[0], r->len[0], 0, pkt, m - 4);
    ASSERT_EQ(r->len[0], 1400);
    ASSERT_EQ(dd_send_pkt(c, r, pkt, m - 3, 5000, 2), MQVPN_OK);
    ASSERT_EQ(r->n, 2);
    ASSERT_EQ(r->icmp_n, 1);
    ASSERT_EQ(r->icmp[20], 3);
    ASSERT_EQ(r->icmp[21], 4);
    ASSERT_EQ(((unsigned)r->icmp[26] << 8) | r->icmp[27], (unsigned)(m - 4));
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 1);
    dd_done(c, r);
}

/* IPv6 needs 1280 for the inner packet: with no room for the header at the
 * start, dedup is off for the connection, and stays off when the MSS grows. */
TEST(dedup_ipv6_no_room_starts_off)
{
    dd_rec_t *r = calloc(1, sizeof(*r));
    mqvpn_client_t *c = dd_client(0, r);
    ASSERT_EQ(mqvpn_client_test_set_addr(c, 6), 0);
    ASSERT_EQ(xqc_h3_ext_masque_udp_mss(1285, RT_STREAM_ID, MQVPN_CTX_IP), 1283);
    ASSERT_EQ(mqvpn_client_test_mss_updated(c, 1285, 0), 1283);
    ASSERT_EQ(mqvpn_client_test_set_dedup(c, 1), 0);
    ASSERT_EQ(mqvpn_client_test_dedup_active(c), 0);
    ASSERT_EQ(mock_log_count_containing(DD_OFF_LOG), 1);
    ASSERT_EQ(mqvpn_client_test_mss_updated(c, 1285, 0), 1283);
    uint8_t pkt[100];
    ASSERT_EQ(dd_send_pkt(c, r, pkt, sizeof(pkt), 5000, 0), MQVPN_OK);
    ASSERT_EQ(r->n, 2);
    for (int i = 0; i < 2; i++)
        dd_expect_plain(r->frame[i], r->len[i], pkt, sizeof(pkt));
    /* the MSS grows: off for this connection, TUN MTU not reduced, no new log */
    ASSERT_EQ(mqvpn_client_test_mss_updated(c, 1400, 0), 1398);
    ASSERT_EQ(mqvpn_client_test_dedup_active(c), 0);
    ASSERT_EQ(mock_log_count_containing(DD_OFF_LOG), 1);
    ASSERT_EQ(dd_send_pkt(c, r, pkt, sizeof(pkt), 5000, 1), MQVPN_OK);
    ASSERT_EQ(r->n, 4);
    for (int i = 2; i < 4; i++)
        dd_expect_plain(r->frame[i], r->len[i], pkt, sizeof(pkt));
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 0);
    dd_done(c, r);
}

/* Until the datagram capacity is known the choice is not made: dedup is off
 * for now, nothing is logged, and the first known capacity decides. */
TEST(dedup_undecided_until_capacity_known)
{
    dd_rec_t *r = calloc(1, sizeof(*r));
    mqvpn_client_t *c = dd_client_mss(0, r, 0);
    ASSERT_EQ(mqvpn_client_test_set_addr(c, 6), 0);
    /* IPv6 with no datagram MSS at all: undecided, not "no room at 1280" */
    ASSERT_EQ(mqvpn_client_test_set_dedup(c, 1), 0);
    ASSERT_EQ(mqvpn_client_test_dedup_active(c), 0);
    ASSERT_EQ(mock_log_count_containing(DD_OFF_LOG), 0);
    /* an MSS too small to carry anything decides nothing either */
    (void)mqvpn_client_test_mss_updated(c, 60, 0);
    ASSERT_EQ(mqvpn_client_test_set_dedup(c, 1), 0);
    ASSERT_EQ(mqvpn_client_test_dedup_active(c), 0);
    ASSERT_EQ(mock_log_count_containing(DD_OFF_LOG), 0);
    ASSERT_EQ(mqvpn_client_test_mss_updated(c, 1400, 0), 1398 - MQVPN_DEDUP_HDR_LEN);
    ASSERT_EQ(mqvpn_client_test_dedup_active(c), 1);
    ASSERT_EQ(mock_log_count_containing(DD_OFF_LOG), 0);
    dd_done(c, r);
    /* a peer that did not accept dedup logs nothing, whatever the capacity */
    r = calloc(1, sizeof(*r));
    c = dd_client(0, r);
    ASSERT_EQ(mqvpn_client_test_set_addr(c, 6), 0);
    ASSERT_EQ(mqvpn_client_test_mss_updated(c, 1285, 0), 1283);
    ASSERT_EQ(mqvpn_client_test_dedup_active(c), 0);
    ASSERT_EQ(mock_log_count_containing(DD_OFF_LOG), 0);
    dd_done(c, r);
}

/* Tunnel decided "on" as IPv4-only, then an IPv6 address arrives (a later
 * capsule) where the capacity has no room: the room is lost, so off. */
TEST(dedup_late_ipv6_address_turns_off)
{
    dd_rec_t *r = calloc(1, sizeof(*r));
    mqvpn_client_t *c = dd_client(1, r);
    ASSERT_EQ(mqvpn_client_test_mss_updated(c, 1285, 0), 1283 - MQVPN_DEDUP_HDR_LEN);
    ASSERT_EQ(mqvpn_client_test_dedup_active(c), 1);
    ASSERT_EQ(mock_log_count_containing(DD_OFF_LOG), 0);
    ASSERT_EQ(mqvpn_client_test_set_addr(c, 6), 0);
    ASSERT_EQ(mqvpn_client_test_set_dedup(c, 1), 0); /* the decision runs again */
    ASSERT_EQ(mqvpn_client_test_dedup_active(c), 0);
    ASSERT_EQ(mock_log_count_containing(DD_OFF_LOG), 1);
    ASSERT_EQ(mqvpn_client_test_mss_updated(c, 1400, 0), 1398);
    ASSERT_EQ(mqvpn_client_test_dedup_active(c), 0);
    ASSERT_EQ(mock_log_count_containing(DD_OFF_LOG), 1);
    dd_done(c, r);
}

/* No path takes the packet and the ordinary send fails for good: the packet
 * is lost and takes no number. */
TEST(dedup_fallback_hard_fail_takes_no_seq)
{
    dd_rec_t *r = calloc(1, sizeof(*r));
    mqvpn_client_t *c = dd_client(1, r);
    uint8_t pkt[100];
    r->hard_all = 1;
    ASSERT_EQ(dd_send_pkt(c, r, pkt, sizeof(pkt), 5000, 0), MQVPN_ERR_ENGINE);
    ASSERT_EQ(r->n, 3);
    ASSERT_EQ(r->accepted, 0);
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 0);
    r->hard_all = 0;
    ASSERT_EQ(dd_send_pkt(c, r, pkt, sizeof(pkt), 5000, 1), MQVPN_OK);
    dd_expect_stamped(r->frame[3], r->len[3], 0, pkt, sizeof(pkt));
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 1);
    dd_done(c, r);
}

/* Dedup that was on and loses its room (the datagram MSS shrinks under an
 * IPv6 tunnel) goes off for good: queued stamped frames leave as plain ones. */
TEST(dedup_ipv6_shrink_latches_off)
{
    dd_rec_t *r = calloc(1, sizeof(*r));
    mqvpn_client_t *c = dd_client(0, r);
    ASSERT_EQ(mqvpn_client_test_set_addr(c, 6), 0);
    ASSERT_EQ(mqvpn_client_test_set_dedup(c, 1), 0);
    ASSERT_EQ(mqvpn_client_test_dedup_active(c), 1);
    uint8_t a[100], b[100];
    r->refuse = 1;
    ASSERT_EQ(dd_send_pkt(c, r, a, sizeof(a), 5000, 0xA1), MQVPN_OK);
    ASSERT_EQ(dd_send_pkt(c, r, b, sizeof(b), 5001, 0xB2), MQVPN_OK);
    ASSERT_EQ(r->frame[0][1], MQVPN_CTX_DEDUP);
    ASSERT_EQ(mqvpn_client_test_mss_updated(c, 1285, 0), 1283);
    ASSERT_EQ(mqvpn_client_test_dedup_active(c), 0);
    ASSERT_EQ(mock_log_count_containing(DD_OFF_LOG), 1);
    /* one drain is refused after the shrink: the frame is offered again as the
     * same plain frame, and the queue entry is whole when it is finally sent */
    r->refuse = 0;
    r->refuse_n = 1;
    int mark = r->n;
    ASSERT_EQ(mqvpn_client_test_drain(c, dd_send, r), 0);
    ASSERT_EQ(r->n - mark, 1);
    ASSERT_EQ(r->ok[mark], 0);
    const uint8_t *f0 = r->frame[mark];
    dd_expect_plain(f0, r->len[mark], f0[2 + 99] == 0xA1 ? a : b, 100);
    ASSERT_EQ(mqvpn_client_test_drain(c, dd_send, r), 0);
    ASSERT_EQ(r->n - mark, 3);
    ASSERT_EQ(r->len[mark + 1], r->len[mark]);
    ASSERT_EQ(memcmp(r->frame[mark + 1], f0, r->len[mark]), 0);
    for (int j = 1; j < 3; j++) {
        const uint8_t *f = r->frame[mark + j];
        ASSERT_EQ(r->ok[mark + j], 1);
        dd_expect_plain(f, r->len[mark + j], f[2 + 99] == 0xA1 ? a : b, 100);
    }
    ASSERT_EQ(r->frame[mark + 1][2 + 99] != r->frame[mark + 2][2 + 99], 1);
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 0);
    /* the MSS grows and shrinks again: still off, still one log line */
    ASSERT_EQ(mqvpn_client_test_mss_updated(c, 1400, 0), 1398);
    ASSERT_EQ(mqvpn_client_test_dedup_active(c), 0);
    ASSERT_EQ(mqvpn_client_test_mss_updated(c, 1285, 0), 1283);
    ASSERT_EQ(mqvpn_client_test_dedup_active(c), 0);
    ASSERT_EQ(mock_log_count_containing(DD_OFF_LOG), 1);
    dd_done(c, r);
}

/* A queued stamped frame the shrunken MSS no longer holds is dropped at the
 * queue exit with a Packet Too Big for what is left, and takes no number. */
TEST(dedup_queue_exit_oversize_icmp)
{
    dd_rec_t *r = calloc(1, sizeof(*r));
    mqvpn_client_t *c = dd_client(1, r);
    ASSERT_EQ(mqvpn_client_test_set_addr(c, 4), 0);
    size_t m = xqc_h3_ext_masque_udp_mss(1400, RT_STREAM_ID, MQVPN_CTX_IP);
    uint8_t pkt[1500];
    r->refuse = 1;
    ASSERT_EQ(dd_send_pkt(c, r, pkt, m - 4, 5000, 9), MQVPN_OK);
    ASSERT_EQ(r->icmp_n, 0);
    ASSERT_EQ(mqvpn_client_test_mss_updated(c, 1340, 0), 1338 - MQVPN_DEDUP_HDR_LEN);
    r->refuse = 0;
    int accepted = r->accepted;
    ASSERT_EQ(mqvpn_client_test_drain(c, dd_send, r), 0);
    ASSERT_EQ(r->accepted, accepted);
    ASSERT_EQ(r->icmp_n, 1);
    ASSERT_EQ(r->icmp[20], 3);
    ASSERT_EQ(r->icmp[21], 4);
    ASSERT_EQ(((unsigned)r->icmp[26] << 8) | r->icmp[27], 1338u - 4);
    ASSERT_EQ(memcmp(r->icmp + 28, pkt, 28), 0);
    ASSERT_EQ(mqvpn_client_test_dedup_next_seq(c), 0);
    dd_done(c, r);
}

TEST(tun_mtu_dedup)
{
    size_t m = xqc_h3_ext_masque_udp_mss(1400, RT_STREAM_ID, MQVPN_CTX_IP);
    mqvpn_client_t *c = rt_client(NULL, 0, 0, 0);
    ASSERT_EQ(mqvpn_client_test_mss_updated(c, 1400, 0), (int)m);
    rt_done(c);
    c = rt_client(NULL, 0, 0, 0);
    ASSERT_EQ(mqvpn_client_test_set_dedup(c, 1), 0);
    ASSERT_EQ(mqvpn_client_test_mss_updated(c, 1400, 0), (int)m - MQVPN_DEDUP_HDR_LEN);
    rt_done(c);
    c = rt_client(NULL, 0, 1, 1);
    ASSERT_EQ(mqvpn_client_test_set_dedup(c, 1), 0);
    ASSERT_EQ(mqvpn_client_test_mss_updated(c, 1400, 1), (int)m - MQVPN_REORDER_HDR_LEN);
    rt_done(c);
}

TEST(strip_unstrip_roundtrip)
{
    static const size_t prefixes[] = {1, 2, 4, 8};
    static const size_t exts[] = {4, 7};
    for (size_t pi = 0; pi < 4; pi++) {
        for (size_t ei = 0; ei < 2; ei++) {
            size_t off = prefixes[pi] + 1, ext = exts[ei], pk = 20;
            uint8_t frame[64], orig[64], plain[64];
            size_t len = off + ext + pk;
            for (size_t i = 0; i < off - 1; i++)
                frame[i] = (uint8_t)(0x80 + i);
            frame[off - 1] = MQVPN_CTX_DEDUP;
            for (size_t i = 0; i < ext; i++)
                frame[off + i] = (uint8_t)(0xE0 + i);
            for (size_t i = 0; i < pk; i++)
                frame[off + ext + i] = (uint8_t)(0x10 + i);
            memcpy(orig, frame, len);
            memcpy(plain, orig, off - 1);
            plain[off - 1] = MQVPN_CTX_IP;
            memcpy(plain + off, orig + off + ext, pk);
            uint8_t *out = NULL;
            size_t out_len = 0;
            mqvpn_dgram_strip_ext(frame, len, off, ext, &out, &out_len);
            ASSERT_EQ(out_len, off + pk);
            ASSERT_EQ(memcmp(out, plain, out_len), 0);
            mqvpn_dgram_unstrip_ext(frame, off, ext, MQVPN_CTX_DEDUP);
            ASSERT_EQ(memcmp(frame, orig, off), 0);
            ASSERT_EQ(memcmp(frame + off + ext, orig + off + ext, pk), 0);
        }
    }
}

TEST(dgram_frame_rejects_bad_params)
{
    uint8_t out[64], pkt[4] = {0}, ext[1] = {0};
    size_t w = 0;
    ASSERT_EQ(mqvpn_dgram_frame(out, sizeof(out), RT_STREAM_ID, MQVPN_CTX_IP, NULL, 1,
                                pkt, sizeof(pkt), &w),
              -XQC_EPARAM);
    ASSERT_EQ(mqvpn_dgram_frame(out, sizeof(out), RT_STREAM_ID, MQVPN_CTX_MAX + 1, ext,
                                sizeof(ext), pkt, sizeof(pkt), &w),
              -XQC_EPARAM);
    ASSERT_EQ(mqvpn_dgram_frame(out, sizeof(out), RT_STREAM_ID, MQVPN_CTX_IP, ext,
                                SIZE_MAX, pkt, 1, &w),
              -XQC_ENOBUF);
    ASSERT_EQ(mqvpn_dgram_frame(out, sizeof(out), RT_STREAM_ID, MQVPN_CTX_IP, NULL, 0,
                                pkt, SIZE_MAX, &w),
              -XQC_ENOBUF);
}

TEST(redundant_lane_raw_with_reorder)
{
    uint16_t ports[] = {4200};
    mqvpn_client_t *c = rt_client(ports, 1, 1, 1);
    rt_stub_t s;
    uint8_t pkt[2000], probe[200], ref[2048];
    uint8_t h0[MQVPN_REORDER_HDR_LEN], h1[MQVPN_REORDER_HDR_LEN],
        h2[MQVPN_REORDER_HDR_LEN];
    size_t refw = 0;
    int do_stamp = -1, redundant = -1;
    size_t raw_max = xqc_h3_ext_masque_udp_mss(1400, RT_STREAM_ID, MQVPN_CTX_IP);

    /* (a) RAW-sized redundant packet: no stamp, no sequence advance. */
    rt_udp_pkt(pkt, raw_max - 4, 4200);
    rt_udp_pkt(probe, sizeof(probe), 4200);
    ASSERT_EQ(mqvpn_client_test_decide_lane(c, pkt, raw_max - 4, &do_stamp, &redundant),
              0 /* TUN_INGRESS_PROCEED */);
    ASSERT_EQ(do_stamp, 0);
    ASSERT_EQ(redundant, 1);
    ASSERT_EQ(mqvpn_client_test_reorder_peek_hdr(c, probe, sizeof(probe), h0),
              0 /* STAMP */);
    ASSERT_EQ(xqc_h3_ext_masque_frame_udp(ref, sizeof(ref), &refw, RT_STREAM_ID,
                                          MQVPN_CTX_IP, pkt, raw_max - 4),
              XQC_OK);
    for (int k = 0; k < 3; k++) {
        rt_stub_init(&s, 10 + 2 * k);
        ASSERT_EQ(mqvpn_client_test_redundant_send(c, pkt, raw_max - 4, rt_send, &s),
                  MQVPN_OK);
        ASSERT_EQ(s.n, 2);
        for (int i = 0; i < 2; i++) {
            ASSERT_EQ(s.frame_len[i], refw);
            ASSERT_EQ(memcmp(s.frame[i], ref, refw), 0);
        }
    }
    ASSERT_EQ(mqvpn_client_test_reorder_peek_hdr(c, probe, sizeof(probe), h2),
              0 /* STAMP */);
    ASSERT_EQ(memcmp(h0, h2, MQVPN_REORDER_HDR_LEN), 0);

    /* (b) non-matching port: normal reorder path, stamped and committed. */
    uint8_t other[200];
    rt_udp_pkt(other, sizeof(other), 4201);
    ASSERT_EQ(mqvpn_client_test_reorder_peek_hdr(c, other, sizeof(other), h1),
              0 /* STAMP */);
    rt_stub_init(&s, 30);
    ASSERT_EQ(mqvpn_client_test_redundant_send(c, other, sizeof(other), rt_send, &s),
              MQVPN_OK);
    ASSERT_EQ(s.n, 1);
    ASSERT_EQ(s.path[0], UINT64_MAX);
    uint8_t stamped[MQVPN_REORDER_HDR_LEN + 200];
    memcpy(stamped, h1, MQVPN_REORDER_HDR_LEN);
    memcpy(stamped + MQVPN_REORDER_HDR_LEN, other, sizeof(other));
    ASSERT_EQ(xqc_h3_ext_masque_frame_udp(ref, sizeof(ref), &refw, RT_STREAM_ID,
                                          MQVPN_CTX_REORDER, stamped, sizeof(stamped)),
              XQC_OK);
    ASSERT_EQ(s.frame_len[0], refw);
    ASSERT_EQ(memcmp(s.frame[0], ref, refw), 0);
    ASSERT_EQ(mqvpn_client_test_reorder_peek_hdr(c, other, sizeof(other), h2),
              0 /* STAMP */);
    ASSERT_NE(memcmp(h1, h2, MQVPN_REORDER_HDR_LEN), 0);

    /* (b2) the largest stamped inner packet is raw_max - HDR_LEN. */
    rt_udp_pkt(pkt, raw_max - MQVPN_REORDER_HDR_LEN, 4201);
    ASSERT_EQ(mqvpn_client_test_decide_lane(c, pkt, raw_max - MQVPN_REORDER_HDR_LEN,
                                            &do_stamp, &redundant),
              0 /* TUN_INGRESS_PROCEED */);
    ASSERT_EQ(do_stamp, 1);
    rt_udp_pkt(pkt, raw_max - MQVPN_REORDER_HDR_LEN + 1, 4201);
    ASSERT_EQ(mqvpn_client_test_decide_lane(c, pkt, raw_max - MQVPN_REORDER_HDR_LEN + 1,
                                            &do_stamp, &redundant),
              1 /* TUN_INGRESS_DROP */);

    /* (c) matching but over the RAW limit: dropped (PTB). */
    rt_udp_pkt(pkt, raw_max + 1, 4200);
    ASSERT_EQ(mqvpn_client_test_decide_lane(c, pkt, raw_max + 1, &do_stamp, &redundant),
              1 /* TUN_INGRESS_DROP */);
    rt_done(c);
}

static int g_dgram_tun_calls;
static size_t g_dgram_tun_len;
static uint8_t g_dgram_tun_buf[256];

static void
count_tun_output(const uint8_t *p, size_t l, void *u)
{
    (void)u;
    g_dgram_tun_calls++;
    g_dgram_tun_len = l <= sizeof(g_dgram_tun_buf) ? l : 0;
    if (g_dgram_tun_len) memcpy(g_dgram_tun_buf, p, l);
}

/* One datagram frame to a client with the TUN active; returns how many times
 * tun_output ran. */
static int
dgram_to_client(uint64_t stream_id, uint64_t ctx_id, const uint8_t *pkt, size_t len)
{
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "1.2.3.4", 443);
    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = count_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;
    mqvpn_client_t *c = mqvpn_client_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    ASSERT_NOT_NULL(c);
    uint8_t frame[128];
    size_t fw = 0;
    ASSERT_EQ(xqc_h3_ext_masque_frame_udp(frame, sizeof(frame), &fw, stream_id, ctx_id,
                                          pkt, len),
              XQC_OK);
    g_dgram_tun_calls = 0;
    ASSERT_EQ(mqvpn_client_test_dgram_read(c, frame, fw, 1), 0);
    int n = g_dgram_tun_calls;
    mqvpn_client_test_conn_free(c);
    mqvpn_client_destroy(c);
    return n;
}

TEST(client_unknown_ctx_dropped)
{
    uint8_t pkt[40];
    rt_udp_pkt(pkt, sizeof(pkt), 5000);
    ASSERT_EQ(dgram_to_client(RT_STREAM_ID, 4, pkt, sizeof(pkt)), 0);
}

TEST(client_wrong_qsid_dropped)
{
    uint8_t pkt[40];
    rt_udp_pkt(pkt, sizeof(pkt), 5000);
    ASSERT_EQ(dgram_to_client(RT_STREAM_ID + 4, MQVPN_CTX_IP, pkt, sizeof(pkt)), 0);
}

TEST(client_ctx0_delivered)
{
    uint8_t pkt[40], want[40];
    rt_udp_pkt(pkt, sizeof(pkt), 5000);
    memcpy(want, pkt, sizeof(want));
    mqvpn_ip_dec_ttl(want, 4);
    ASSERT_EQ(dgram_to_client(RT_STREAM_ID, MQVPN_CTX_IP, pkt, sizeof(pkt)), 1);
    ASSERT_EQ(g_dgram_tun_len, sizeof(want));
    ASSERT_EQ(memcmp(g_dgram_tun_buf, want, sizeof(want)), 0);
}

/* One datagram to a client that went through a real connect() (so it holds
 * the Reorder engines when Reorder is on); returns how many times tun_output
 * ran. */
static int
dgram_to_connected_client(int reorder_on, int tun_active, uint64_t ctx_id,
                          const uint8_t *payload, size_t len,
                          mqvpn_reorder_stats_t *before, mqvpn_reorder_stats_t *after)
{
    g_log_n = 0;
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_server(cfg, "127.0.0.1", 1);
    if (reorder_on) mqvpn_config_set_reorder_enabled(cfg, MQVPN_REORDER_ON);
    mqvpn_client_callbacks_t cbs = MQVPN_CLIENT_CALLBACKS_INIT;
    cbs.tun_output = count_tun_output;
    cbs.tunnel_config_ready = dummy_config_ready;
    cbs.log = mock_log;
    mqvpn_client_t *c = mqvpn_client_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    ASSERT_NOT_NULL(c);
    fake_transport_t *t = next_fake();
    t->mode = FAKE_ACCEPT_ALL;
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(1);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    mqvpn_client_set_server_addr(c, (struct sockaddr *)&sa, sizeof(sa));
    ASSERT_NE(mqvpn_client_add_path(c, NULL, fake_path_ops(), t, NULL),
              (mqvpn_path_handle_t)-1);
    ASSERT_EQ(mqvpn_client_connect(c), MQVPN_OK);

    uint8_t frame[256];
    size_t fw = 0;
    ASSERT_EQ(xqc_h3_ext_masque_frame_udp(frame, sizeof(frame), &fw, RT_STREAM_ID, ctx_id,
                                          payload, len),
              XQC_OK);
    g_dgram_tun_calls = 0;
    if (before) ASSERT_EQ(mqvpn_client_get_reorder_stats(c, before), 0);
    ASSERT_EQ(mqvpn_client_test_dgram_read(c, frame, fw, tun_active), 0);
    if (after) ASSERT_EQ(mqvpn_client_get_reorder_stats(c, after), 0);
    int n = g_dgram_tun_calls;
    mqvpn_client_destroy(c);
    return n;
}

/* [flags][seq48][UDP packet] for Context ID 2 */
static size_t
reorder_payload(uint8_t *buf, uint64_t seq)
{
    uint8_t pkt[40];
    rt_udp_pkt(pkt, sizeof(pkt), 5000);
    mqvpn_reorder_wire_encode(buf, 0, seq);
    memcpy(buf + MQVPN_REORDER_HDR_LEN, pkt, sizeof(pkt));
    return MQVPN_REORDER_HDR_LEN + sizeof(pkt);
}

TEST(client_ctx2_registered_delivered)
{
    uint8_t buf[64];
    size_t n = reorder_payload(buf, 0);
    ASSERT_EQ(dgram_to_connected_client(1, 1, MQVPN_CTX_REORDER, buf, n, NULL, NULL), 1);
}

TEST(client_ctx2_before_tunnel_dropped)
{
    uint8_t buf[64];
    size_t n = reorder_payload(buf, 0);
    ASSERT_EQ(dgram_to_connected_client(1, 0, MQVPN_CTX_REORDER, buf, n, NULL, NULL), 0);
}

TEST(client_ctx2_reorder_off_dropped)
{
    uint8_t buf[64];
    size_t n = reorder_payload(buf, 0);
    ASSERT_EQ(dgram_to_connected_client(0, 1, MQVPN_CTX_REORDER, buf, n, NULL, NULL), 0);
}

TEST(client_ctx0_non_ip_dropped)
{
    /* an old v1 frame: type 0x01, flags, seq48, then the packet */
    uint8_t buf[64] = {0x01, 0, 0, 0, 0, 0, 0, 0};
    uint8_t pkt[40];
    rt_udp_pkt(pkt, sizeof(pkt), 5000);
    memcpy(buf + 8, pkt, sizeof(pkt));
    mqvpn_reorder_stats_t b, a;
    ASSERT_EQ(dgram_to_connected_client(1, 1, MQVPN_CTX_IP, buf, 8 + sizeof(pkt), &b, &a),
              0);
    ASSERT_EQ(memcmp(&a, &b, sizeof(a)), 0);
}

TEST(client_ctx2_short_dropped)
{
    uint8_t buf[MQVPN_REORDER_HDR_LEN - 1] = {0};
    ASSERT_EQ(
        dgram_to_connected_client(1, 1, MQVPN_CTX_REORDER, buf, sizeof(buf), NULL, NULL),
        0);
}

TEST(client_ctx4_dropped)
{
    /* the client never receives Context ID 4 */
    uint8_t buf[MQVPN_DEDUP_HDR_LEN + 40] = {0};
    uint8_t pkt[40];
    rt_udp_pkt(pkt, sizeof(pkt), 5000);
    memcpy(buf + MQVPN_DEDUP_HDR_LEN, pkt, sizeof(pkt));
    ASSERT_EQ(
        dgram_to_connected_client(1, 1, MQVPN_CTX_DEDUP, buf, sizeof(buf), NULL, NULL),
        0);
}

/* ── Main ── */

int
main(void)
{
    printf("test_api:\n");

    /* Config tests */
    run_config_new_free();
    run_config_free_null();
    run_config_set_server();
    run_config_set_auth_key();
    run_config_add_remove_user();
    run_config_add_user_ip_accepts();
    run_config_add_user_ip_rejects();
    run_config_add_user_rejects_long_name();
    run_config_users_json_long_name();
    run_config_users_json_ip();
    run_config_add_user_max_capacity();
    run_config_username_length();
    run_config_load_json();
    run_config_set_redundant_validates();
    run_config_json_redundant();
    run_config_redundant_dedup();
    run_config_load_json_pin();
    run_config_load_json_duplicate_users_last_wins();
    run_config_load_json_invalid_users();
    run_config_load_json_users_brace_in_string_value();
    run_config_load_json_invalid_tuning();
    run_api_json_syntax_error_rejected();
    run_api_json_nested_and_duplicate();
    run_api_json_skip_vs_hard_error();
    run_api_json_redundant_ports_decoded_length();
    run_api_json_users_reset_and_partial();
    run_config_set_tls_server_name();
    run_config_set_insecure();
    run_config_set_tun_mtu();
    run_config_set_path_mtu();
    run_config_set_scheduler();
    run_config_sched_knob_setters();
    run_config_sched_knobs_from_json();
    run_config_set_cc();
    run_config_load_json_reinjection();
    run_config_json_reinjection_dgram_rejected();
    run_config_set_reinjection();
    run_config_set_reinjection_deadline_params();
    run_config_set_init_max_path_id();
    run_config_set_log_level();
    run_config_set_cert_verifier();
    run_client_new_warns_when_insecure_overrides_verifier();
    run_config_set_reconnect();
    run_config_set_killswitch_hint();
    run_config_set_listen();
    run_config_set_subnet();
    run_config_set_tls_cert();
    run_config_set_max_clients();
    run_config_set_multipath();
    run_config_set_hybrid();
    run_config_set_udp_gso();
    run_config_set_bbr2_flags();

    /* ABI tests */
    run_callbacks_abi_init();
    run_server_callbacks_abi_init();

    /* Error/version tests */
    run_error_string();
    run_client_state_string();
    run_version_string();

    /* Client lifecycle tests */
    run_client_new_null_args();
    run_client_new_missing_required_callbacks();
    run_client_new_abi_mismatch();
    run_client_redundant_copies_callback();
    run_client_destroy_null();

    /* State machine tests */
    run_client_new_creates_idle();
    run_client_connect_transitions_to_connecting();
    run_client_connect_from_invalid_state();
    run_client_disconnect_from_connecting();
    run_client_disconnect_from_idle();
    run_client_tick_null_safety();
    run_client_tick_ok();
    run_client_logs_bbr2_flags();

    /* Query tests */
    run_client_get_state_null();
    run_client_get_stats();
    run_client_get_reorder_stats_null_args();
    run_client_get_reorder_stats_zero_fill_when_unconnected();
    run_client_get_interest();

    /* Path management tests */
    run_client_add_path();
    run_path_initial_stats_zero();
    run_path_stats_after_recv();
    run_session_rx_counts_wire_bytes();
    run_session_rx_survives_path_readd();
    run_get_paths_null_safety();
    run_client_remove_path();
    run_get_paths_lifetime();
    run_get_path_stats_stride();
    run_client_add_path_max();

    /* TUN control tests */
    run_client_set_tun_active();

    /* I/O feed tests */
    run_client_on_tun_packet_null();
    run_client_on_socket_recv_null();

    /* I/O error path tests */
    run_on_tun_packet_no_connection();
    run_on_tun_packet_zero_length();
    run_on_tun_packet_null_pkt();
    run_on_socket_recv_zero_length();
    run_on_socket_recv_too_large();
    run_on_socket_recv_null_pkt();

    /* Path drop tests */
    run_drop_path_null_client();
    run_drop_path_invalid_handle();
    run_drop_path_sets_closed();
    run_drop_path_double_drop();
    run_first_active_handle_with_no_paths_is_minus_one();
    run_first_active_handle_returns_only_path();
    run_first_active_handle_skips_dropped_primary();
    run_activation_failure_first_retry_marks_create_wait();
    run_activation_failure_pins_create_wait_internal();
    run_activation_failure_invalid_handle_returns_error();
    run_activation_failure_eventually_closes_path();
    run_cb_path_removed_validating_to_create_wait();
    run_remove_live_primary_emits_abandon();

    /* path_event close-out semantics */
    run_remove_path_emits_closed_event_when_active();
    run_remove_path_does_not_emit_when_already_closed();
    run_drop_path_emits_closed_event_when_active();
    run_drop_path_does_not_emit_when_already_closed();
    run_rollback_after_activation_failure_emits_event_then_closed();

    /* Primary-path rotation (issue #46) + OMR fallback composite */
    run_failover_backup_flag_decides_standby();
    run_failover_unflagged_paths_are_primaries();
    run_backup_fec_without_flag_backs_up_on_secondaries();
    run_backup_flag_has_no_effect_with_wlb();
    run_failover_readded_primary_is_not_backup();
    run_get_send_handle_prefers_rotated_primary_when_active();
    run_get_send_handle_falls_back_to_first_active_when_primary_dropped();
    run_client_next_primary_idx_skips_closed_and_inactive();

    /* Permanent path-create failure (XQC_EMP_CREATE_PATH) */
    run_path_create_permanent_failure_marks_closed_immediately();
    run_path_create_permanent_failure_emits_closed_event();
    run_path_create_permanent_failure_invalid_handle_returns_error();
    run_path_create_permanent_failure_idempotent();

    /* Handshake stall watchdog */
    run_handshake_stall_not_triggered_when_idle();
    run_handshake_stall_not_triggered_within_threshold();
    run_handshake_stall_triggered_after_threshold();
    run_handshake_stall_only_in_connecting_state();
    run_client_set_state_to_connecting_records_handshake_start();
    run_client_set_state_leaving_connecting_clears_handshake_start();

    /* CONNECT-IP failure classification */
    run_classify_status_401_is_auth();
    run_classify_status_403_is_auth();
    run_classify_status_404_is_protocol();
    run_classify_status_500_is_protocol();
    run_classify_status_zero_is_protocol();
    run_connect_fail_signals_tunnel_closed_exactly_once();
    run_conn_close_skips_closed_after_connect_fail();
    run_conn_close_fires_closed_when_not_latched();

    /* CONNECT-IP :status scan hardening + close classification */
    run_headers_duplicate_status_first_final_wins();
    run_headers_status_after_failure_latch_ignored();
    run_headers_status_across_sections_first_wins();
    run_headers_interim_1xx_not_a_failure();
    run_headers_malformed_status_length_latches_failure();
    run_reorder_echo_ignored_outside_deciding_200_section();
    run_dedup_echo_in_deciding_200_section_sets_flag();
    run_dedup_echo_ignored_outside_deciding_200_section();
    run_dedup_echo_wrong_value_rejected();
    run_dedup_echo_not_advertised_ignored();
    run_dedup_advertised_not_accepted_logged_once();
    run_echo_v1_rejected();
    run_reorder_echo_in_deciding_200_section_sets_flag();
    run_mss_update_reserves_reorder_header();
    run_scan_headers_sched_echo_on_200();
    run_scan_headers_sched_echo_ignored_on_403();
    run_scan_headers_sched_echo_interim_ignored();
    run_scan_headers_no_sched_echo();
    run_scan_headers_sched_echo_invalid();
    run_add_path_held_stays_pending();
    run_client_reset_clears_hold();
    run_ready_to_create_path_held_stays_pending();
    run_release_before_multipath_ready_only_clears();
    run_release_without_echo_clears_hold();
    run_no_request_never_holds();
    run_request_close_during_local_shutdown_keeps_closed_reason();
    run_request_close_server_rst_still_signals_protocol();
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    run_client_new_warns_tcp_max_flows_above_pool_bound();
    run_client_new_quiet_tcp_max_flows_at_pool_bound();
    run_client_new_warn_keys_on_sanitized_flows();
#endif

    run_client_set_state_reconnecting_clears_handshake_start();
    run_get_interest_includes_handshake_stall_deadline();

    /* get_interest Recovery timer: CREATE_WAIT retry-deadline wake (220a2e6) */
    run_get_interest_recovery_create_wait_future_clamps_wake();
    run_get_interest_recovery_create_wait_past_forces_1ms();
    run_get_interest_recovery_ignores_slot_without_retry_deadline();
    run_get_interest_recovery_inert_when_not_established();
    run_get_interest_stability_future_clamps_wake();
    run_get_interest_stability_past_forces_1ms();
    run_get_interest_stability_ignores_dead_path();
    run_get_interest_stability_two_paths_takes_min_deadline();
    run_get_interest_stability_overdue_wins_over_future_path();
    run_get_interest_stability_future_does_not_extend_smaller_wake();

    /* Path reactivation tests */
    run_reactivate_path_null_client();
    run_reactivate_path_not_established();
    run_reactivate_slot_eligible_create_wait();
    run_reactivate_slot_eligible_rejects_validating();
    run_add_path_with_outcome_null_outcome_acts_as_alias();
    run_add_path_with_outcome_defers_to_ok_when_multipath_not_ready();
    run_add_path_with_outcome_invalid_args_return_minus_one();

    /* ABI 3 transport contract */
    run_add_path_rejects_bad_ops();
    run_add_path_rejects_oversized_local_addr_len();
    run_add_path_struct_size_partway_through_optional_field_ignores_it();
    run_add_path_copies_ops_table();
    run_null_ctx_minimal_ops_is_legal();
    run_released_ordering_and_retired_stats_survive_cycles();
    run_add_while_dropped_slot_unreleased_appends();
    run_released_on_pending_slot_is_invalid_state();
    run_get_stats_failure_consumes_nothing_but_release_runs();
    run_destroy_finalises_every_attached_ctx_once();
    run_send_accept_all_carries_initial_packet_and_bytes();
    run_would_block_keeps_connection_alive_and_counts_nothing();
    run_would_block_does_not_latch_the_transport();
    run_failed_with_sibling_attached_is_eagain_not_close();
    run_failed_on_sole_attached_slot_is_downgraded_to_eagain();
    run_no_attached_slot_maps_to_socket_error_and_closes();
    run_transport_send_mapping_partial_would_block_zero_bogus();
    run_send_failures_log_is_bounded();
    run_send_failure_is_reported_again_after_the_interval();
    run_xquic_send_error_lines_are_not_forwarded();
    run_negotiated_unknown_before_tunnel();
    run_negotiated_reorder_refused();
    run_negotiated_reorder_on();
    run_negotiated_reorder_off_when_not_requested();
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    run_tcp_501_latches_refused();
#endif
    run_handshake_timeout_flag();
    run_path_fail_no_answer_on_stalled_primary();
    run_path_fail_send_before_active();
    run_stall_after_reported_failure_is_no_timeout();
    run_send_failure_names_only_its_attempt();
    run_send_failure_on_active_path_sets_nothing();
    run_path_fail_dropped_is_set_before_the_event();

    run_redundant_send_every_path();
    run_redundant_send_eagain_all_paths();
    run_redundant_send_eagain_all_paths_queues();
    run_redundant_send_partial_eagain();
    run_redundant_send_hard_errors_fall_back();
    run_redundant_send_mixed_error_eagain();
    run_redundant_overload_sends_once();
    run_redundant_counters_per_original();
    run_redundant_slot_reuse_old_notifications();
    run_redundant_non_matching_untouched();
    run_redundant_tables_full_fall_back();
    run_dgram_queue_drops_leave_no_reorder_gap();
    run_dedup_copies_share_seq();
    run_dedup_off_without_peer();
    run_dedup_partial_accept_commits_once();
    run_dedup_none_accept_then_fallback();
    run_dedup_all_eagain_queued_seq_at_exit();
    run_dedup_queue_drop_leaves_no_hole();
    run_dedup_queue_refused_repeatedly();
    run_dedup_overload_single_send_stamped();
    run_dedup_mtu_edges();
    run_dedup_ipv6_no_room_starts_off();
    run_dedup_ipv6_shrink_latches_off();
    run_dedup_fallback_hard_fail_takes_no_seq();
    run_dedup_late_ipv6_address_turns_off();
    run_dedup_undecided_until_capacity_known();
    run_dedup_queue_exit_oversize_icmp();
    run_tun_mtu_dedup();
    run_strip_unstrip_roundtrip();
    run_dgram_frame_rejects_bad_params();
    run_frame_raw_fallback_matches_plain_frame();
    run_redundant_lane_raw_with_reorder();
    run_client_unknown_ctx_dropped();
    run_client_wrong_qsid_dropped();
    run_client_ctx0_delivered();
    run_client_ctx2_registered_delivered();
    run_client_ctx2_before_tunnel_dropped();
    run_client_ctx2_reorder_off_dropped();
    run_client_ctx0_non_ip_dropped();
    run_client_ctx2_short_dropped();
    run_client_ctx4_dropped();
    run_set_server_addr_learns_dialed_address();
    run_set_server_addr_reads_only_what_it_is_given();

    /* Server info tests */
    run_server_get_client_info_null_safety();

    /* Utility tests */
    run_generate_key();
    run_address_assign_validate();

    printf("\n  %d/%d tests passed\n", g_tests_passed, g_tests_run);
    return g_tests_passed == g_tests_run ? 0 : 1;
}
