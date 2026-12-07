// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#undef NDEBUG
#include "mgmt_dispatch.h"
#include "mgmt_provider.h"
#include "cmp_error.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failed = 0;

#define CHECK(cond)                                                         \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            g_failed++;                                                     \
        }                                                                   \
    } while (0)

/* Fake control: records every op call, in order, as one letter each. */
typedef struct {
    char calls[32]; /* c = connect, d = disconnect, r = reconnect, f = flush, h = handler
                     */
    int got_null_cfg;
    char cfg[256];
    int rc;          /* returned by connect / reconnect */
    uint64_t gen;    /* written by connect / reconnect when rc == 0 */
    const char *err; /* written by connect when rc != 0 */
} fake_ctl_t;

static fake_ctl_t g_f;

static void
rec(char op)
{
    size_t n = strlen(g_f.calls);
    if (n + 1 < sizeof(g_f.calls)) g_f.calls[n] = op;
}

static int
f_connect(void *ctx, const char *cfg_json, uint64_t *generation, char *err, size_t errlen)
{
    (void)ctx;
    rec('c');
    g_f.got_null_cfg = cfg_json == NULL;
    if (cfg_json) snprintf(g_f.cfg, sizeof(g_f.cfg), "%s", cfg_json);
    if (g_f.rc && g_f.err) snprintf(err, errlen, "%s", g_f.err);
    if (g_f.rc == 0) *generation = g_f.gen;
    return g_f.rc;
}

static int
f_disconnect(void *ctx)
{
    (void)ctx;
    rec('d');
    return 0;
}

static int
f_reconnect(void *ctx, uint64_t *generation)
{
    (void)ctx;
    rec('r');
    if (g_f.rc == 0) *generation = g_f.gen;
    return g_f.rc;
}

static void
f_flush(void *ctx)
{
    (void)ctx;
    rec('f');
}

static int
f_pending(void *ctx)
{
    (void)ctx;
    return 0;
}

static const mgmt_control_t k_ctl = {
    .ctx = &g_f,
    .connect = f_connect,
    .disconnect = f_disconnect,
    .reconnect = f_reconnect,
    .flush = f_flush,
    .pending = f_pending,
};

static mgmt_core_t g_core = {.endpoint_version = "t", .control = &k_ctl};
static mgmt_line_t g_line;

static void
reset(void)
{
    memset(&g_f, 0, sizeof(g_f));
}

static yyjson_doc *
send_as(mgmt_conn_state_t *conn, const char *line)
{
    int ec = 0;
    free(g_line.buf);
    memset(&g_line, 0, sizeof(g_line));
    if (mgmt_dispatch_line(&g_core, conn, line, strlen(line), &g_line, &ec) != 0)
        return NULL;
    return yyjson_read(g_line.buf, g_line.len, YYJSON_READ_NOFLAG);
}

static yyjson_doc *
call_admin(const char *line)
{
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    return send_as(&conn, line);
}

static yyjson_val *
root(yyjson_doc *d, const char *k)
{
    return yyjson_obj_get(yyjson_doc_get_root(d), k);
}

static int
err_code(yyjson_doc *d)
{
    return (int)yyjson_get_sint(yyjson_obj_get(root(d, "error"), "code"));
}

static const char *
err_msg(yyjson_doc *d)
{
    return yyjson_get_str(yyjson_obj_get(root(d, "error"), "message"));
}

static int
is_empty_result(yyjson_doc *d)
{
    yyjson_val *r = root(d, "result");
    return yyjson_is_obj(r) && yyjson_obj_size(r) == 0;
}

/* result is {"session_generation": g} and nothing else */
static int
result_gen_is(yyjson_doc *d, uint64_t g)
{
    yyjson_val *r = root(d, "result");
    yyjson_val *v = yyjson_obj_get(r, "session_generation");
    return yyjson_is_obj(r) && yyjson_obj_size(r) == 1 && yyjson_is_uint(v) &&
           yyjson_get_uint(v) == g;
}

#define REQ(m)     "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"" m "\"}"
#define REQP(m, p) "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"" m "\",\"params\":" p "}"

static void
connect_without_config(void)
{
    puts("connect_without_config");
    reset();
    g_f.gen = 7;
    yyjson_doc *d = call_admin(REQ("session.connect"));
    CHECK(d && result_gen_is(d, 7));
    CHECK(strcmp(g_f.calls, "fc") == 0);
    CHECK(g_f.got_null_cfg);
    yyjson_doc_free(d);
}

static void
connect_with_config(void)
{
    puts("connect_with_config");
    reset();
    g_f.gen = 7;
    yyjson_doc *d =
        call_admin(REQP("session.connect",
                        "{\"config\":{\"server_addr\":\"a:443\",\"auth_key\":\"k\"}}"));
    CHECK(d && result_gen_is(d, 7));
    CHECK(strcmp(g_f.calls, "fc") == 0 && !g_f.got_null_cfg);
    yyjson_doc *c = yyjson_read(g_f.cfg, strlen(g_f.cfg), YYJSON_READ_NOFLAG);
    yyjson_val *o = yyjson_doc_get_root(c);
    CHECK(c && yyjson_is_obj(o) && yyjson_obj_size(o) == 2);
    CHECK(yyjson_equals_str(yyjson_obj_get(o, "server_addr"), "a:443"));
    CHECK(yyjson_equals_str(yyjson_obj_get(o, "auth_key"), "k"));
    yyjson_doc_free(c);
    yyjson_doc_free(d);
}

static void
connect_config_not_object(void)
{
    puts("connect_config_not_object");
    reset();
    yyjson_doc *d = call_admin(REQP("session.connect", "{\"config\":5}"));
    CHECK(d && err_code(d) == CMP_E_INVALID_PARAMS);
    yyjson_val *det = yyjson_obj_get(yyjson_obj_get(root(d, "error"), "data"), "details");
    CHECK(yyjson_equals_str(yyjson_obj_get(det, "param"), "config"));
    CHECK(strchr(g_f.calls, 'c') == NULL);
    yyjson_doc_free(d);
}

static void
connect_error_passthrough(void)
{
    puts("connect_error_passthrough");
    reset();
    g_f.rc = CMP_E_CONFIG_INVALID;
    g_f.err = "server address is required";
    yyjson_doc *d = call_admin(REQ("session.connect"));
    CHECK(d && err_code(d) == 1002);
    CHECK(d && err_msg(d) && strcmp(err_msg(d), "server address is required") == 0);
    CHECK(d && root(d, "result") == NULL);
    yyjson_doc_free(d);

    reset();
    g_f.rc = CMP_E_SESSION_ACTIVE;
    g_f.err = "";
    d = call_admin(REQ("session.connect"));
    CHECK(d && err_code(d) == 1015);
    CHECK(d && err_msg(d) && strcmp(err_msg(d), "session active") == 0);
    yyjson_doc_free(d);

    reset();
    g_f.rc = CMP_E_CONFIG_INVALID;
    g_f.err = "bad \xC3"; /* cut mid-character */
    d = call_admin(REQ("session.connect"));
    CHECK(d && err_code(d) == 1002);
    CHECK(d && err_msg(d) && strcmp(err_msg(d), "config invalid") == 0);
    yyjson_doc_free(d);
}

static void
disconnect_ok(void)
{
    puts("disconnect_ok");
    reset();
    yyjson_doc *d = call_admin(REQ("session.disconnect"));
    CHECK(d && is_empty_result(d));
    CHECK(strcmp(g_f.calls, "fd") == 0);
    yyjson_doc_free(d);
}

static void
reconnect_not_connected(void)
{
    puts("reconnect_not_connected");
    reset();
    g_f.gen = 7;
    yyjson_doc *d = call_admin(REQ("session.reconnect"));
    CHECK(d && result_gen_is(d, 7));
    CHECK(strcmp(g_f.calls, "fr") == 0);
    yyjson_doc_free(d);

    reset();
    g_f.rc = CMP_E_NOT_CONNECTED;
    d = call_admin(REQ("session.reconnect"));
    CHECK(d && err_code(d) == 1001);
    CHECK(d && err_msg(d) && strcmp(err_msg(d), "not connected") == 0);
    CHECK(d && root(d, "result") == NULL);
    yyjson_doc_free(d);
}

static int
caps_has(yyjson_doc *d, const char *cap)
{
    yyjson_val *caps = yyjson_obj_get(root(d, "result"), "capabilities");
    yyjson_arr_iter it = yyjson_arr_iter_with(caps);
    yyjson_val *v;
    while ((v = yyjson_arr_iter_next(&it)) != NULL)
        if (yyjson_equals_str(v, cap)) return 1;
    return 0;
}

#define HELLO REQP("system.hello", "{\"cmp_versions\":[\"1.0\"]}")

static void
no_control(void)
{
    puts("no_control");
    reset();
    g_core.control = NULL;
    const char *m[] = {REQ("session.connect"), REQ("session.disconnect"),
                       REQ("session.reconnect")};
    for (size_t i = 0; i < 3; i++) {
        yyjson_doc *d = call_admin(m[i]);
        CHECK(d && err_code(d) == CMP_E_UNSUPPORTED);
        yyjson_doc_free(d);
    }
    yyjson_doc *d = call_admin(REQ("system.capabilities"));
    CHECK(d && yyjson_is_arr(yyjson_obj_get(root(d, "result"), "capabilities")));
    CHECK(d && !caps_has(d, "session"));
    yyjson_doc_free(d);
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN};
    d = send_as(&conn, HELLO);
    CHECK(d && yyjson_is_arr(yyjson_obj_get(root(d, "result"), "capabilities")));
    CHECK(d && !caps_has(d, "session"));
    yyjson_doc_free(d);
    CHECK(g_f.calls[0] == '\0'); /* nothing reached the absent control */

    g_core.control = &k_ctl;
    d = call_admin(REQ("system.capabilities"));
    CHECK(d && caps_has(d, "session"));
    yyjson_doc_free(d);
    mgmt_conn_state_t conn2 = {.role = MGMT_ROLE_ADMIN};
    d = send_as(&conn2, HELLO);
    CHECK(d && caps_has(d, "session"));
    yyjson_doc_free(d);
}

static int
h_mark(mgmt_call_t *c, yyjson_mut_val **result)
{
    rec('h');
    *result = yyjson_mut_obj(c->doc);
    return 0;
}

static void
flush_before_dispatch(void)
{
    puts("flush_before_dispatch");
    const mgmt_method_t tbl[] = {{.name = "t.mark",
                                  .requires_handshake = 1,
                                  .min_role = MGMT_ROLE_ADMIN,
                                  .fn = h_mark}};
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    mgmt_line_t out = {0};
    int ec = 0;
    const char *req = REQ("t.mark");
    reset();
    CHECK(mgmt_dispatch_line_ex(tbl, 1, &g_core, &conn, req, strlen(req), &out, &ec) ==
          0);
    CHECK(strcmp(g_f.calls, "fh") == 0);
    free(out.buf);

    reset();
    yyjson_doc *d =
        call_admin(REQ("status.get")); /* no provider: an error reply, still flushed */
    CHECK(d != NULL);
    CHECK(strcmp(g_f.calls, "f") == 0);
    yyjson_doc_free(d);

    reset();
    d = call_admin("{\"jsonrpc\":\"2.0\",\"method\":\"system.ping\"}"); /* notification */
    CHECK(d == NULL && g_line.buf == NULL);
    CHECK(strcmp(g_f.calls, "f") == 0);

    reset();
    d = call_admin("{not json");
    CHECK(d && err_code(d) == CMP_E_PARSE_ERROR);
    CHECK(strcmp(g_f.calls, "f") == 0);
    yyjson_doc_free(d);
}

static void
handshake_and_role(void)
{
    puts("handshake_and_role");
    const char *m[] = {REQ("session.connect"), REQ("session.disconnect"),
                       REQ("session.reconnect")};
    const char *want[] = {"ffc", "ffd", "ffr"};
    for (size_t i = 0; i < 3; i++) {
        reset();
        mgmt_conn_state_t pre = {.role = MGMT_ROLE_USER, .handshake_done = 0};
        yyjson_doc *d = send_as(&pre, m[i]);
        CHECK(d && err_code(d) == CMP_E_HANDSHAKE_REQUIRED);
        yyjson_doc_free(d);
        mgmt_conn_state_t user = {.role = MGMT_ROLE_USER, .handshake_done = 1};
        d = send_as(&user, m[i]);
        CHECK(d && root(d, "error") == NULL);
        yyjson_doc_free(d);
        CHECK(strcmp(g_f.calls, want[i]) == 0); /* the user's op ran */
    }
}

int
main(void)
{
    connect_without_config();
    connect_with_config();
    connect_config_not_object();
    connect_error_passthrough();
    disconnect_ok();
    reconnect_not_connected();
    no_control();
    flush_before_dispatch();
    handshake_and_role();
    free(g_line.buf);
    return g_failed ? 1 : 0;
}
