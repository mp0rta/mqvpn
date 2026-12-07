// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#undef NDEBUG
#include "mgmt_dispatch.h"
#include "mgmt_rpc.h"
#include "cmp_error.h"
#include "cmp_proto.h"

#include <stdint.h>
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

static mgmt_core_t g_core = {.endpoint_version = "9.9.9-test", .provider = NULL};

static int g_last_rc;
static int g_last_err_code;
static mgmt_line_t g_line; /* last response, freed by the next run() */
static int g_handler_calls;

/* Dispatch via table (NULL = built-in) and parse the reply; NULL if none. */
static yyjson_doc *
run_ex(const mgmt_method_t *tbl, size_t n, const char *line, mgmt_conn_state_t *conn)
{
    free(g_line.buf);
    memset(&g_line, 0, sizeof(g_line));
    g_last_err_code = 0;
    if (tbl)
        g_last_rc = mgmt_dispatch_line_ex(tbl, n, &g_core, conn, line, strlen(line),
                                          &g_line, &g_last_err_code);
    else
        g_last_rc = mgmt_dispatch_line(&g_core, conn, line, strlen(line), &g_line,
                                       &g_last_err_code);
    if (g_last_rc != 0 || !g_line.buf) return NULL;
    return yyjson_read(g_line.buf, g_line.len, YYJSON_READ_NOFLAG);
}

static yyjson_doc *
run(const char *line, mgmt_conn_state_t *conn)
{
    return run_ex(NULL, 0, line, conn);
}

static yyjson_val *
get(yyjson_doc *d, const char *k)
{
    return yyjson_obj_get(yyjson_doc_get_root(d), k);
}

static int
err_code(yyjson_doc *d)
{
    yyjson_val *c = yyjson_obj_get(get(d, "error"), "code");
    return yyjson_is_int(c) ? (int)yyjson_get_sint(c) : 0;
}

/* Run `line`, expect an error reply with `code`; has_id 0 = id must be null. */
static void
expect_err(const char *line, int code, int has_id, int64_t id)
{
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    yyjson_doc *d = run(line, &conn);
    CHECK(d != NULL);
    if (!d) return;
    CHECK(err_code(d) == code);
    CHECK(g_last_err_code == code);
    CHECK(get(d, "result") == NULL);
    yyjson_val *i = get(d, "id");
    if (has_id) {
        CHECK(yyjson_is_int(i));
        CHECK(yyjson_get_sint(i) == id);
    } else {
        CHECK(yyjson_is_null(i));
    }
    yyjson_doc_free(d);
}

static void
dispatch_batch_rejected(void)
{
    puts("dispatch_batch_rejected");
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    yyjson_doc *d =
        run("[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.ping\"}]", &conn);
    CHECK(d != NULL);
    if (!d) return;
    CHECK(err_code(d) == -32600);
    CHECK(yyjson_is_null(get(d, "id")));
    yyjson_val *nm = yyjson_obj_get(yyjson_obj_get(get(d, "error"), "data"), "name");
    CHECK(nm && strcmp(yyjson_get_str(nm), "MQVPN_CLIENT_INVALID_REQUEST") == 0);
    yyjson_doc_free(d);
}

static void
dispatch_parse_error(void)
{
    puts("dispatch_parse_error");
    expect_err("{\"jsonrpc\":", -32700, 0, 0);
    expect_err("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.ping\"} trailing",
               -32700, 0, 0);
}

static void
dispatch_invalid_envelope(void)
{
    puts("dispatch_invalid_envelope");
    expect_err("{\"id\":1,\"method\":\"system.ping\"}", -32600, 1, 1);
    expect_err("{\"jsonrpc\":\"2\",\"id\":1,\"method\":\"system.ping\"}", -32600, 1, 1);
    expect_err("{\"jsonrpc\":\"2.0\",\"id\":1.5,\"method\":\"system.ping\"}", -32600, 0,
               0);
    expect_err("{\"jsonrpc\":\"2.0\",\"id\":{\"a\":1},\"method\":\"system.ping\"}",
               -32600, 0, 0);
    expect_err("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":5}", -32600, 1, 1);
    expect_err("{\"jsonrpc\":\"2.0\",\"id\":1}", -32600, 1, 1);
    expect_err("\"not an object\"", -32600, 0, 0);
    expect_err("42", -32600, 0, 0);
    /* no id, but not a valid request either: an error, not a silent drop */
    expect_err("{}", -32600, 0, 0);
    expect_err("{\"method\":\"system.ping\"}", -32600, 0, 0);
    expect_err("{\"jsonrpc\":\"2.0\",\"method\":5}", -32600, 0, 0);
}

static void
dispatch_params_array_invalid(void)
{
    puts("dispatch_params_array_invalid");
    expect_err(
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"system.hello\",\"params\":[1]}",
        -32602, 1, 7);
}

static void
dispatch_notification_no_reply(void)
{
    puts("dispatch_notification_no_reply");
    const char *lines[] = {"{\"jsonrpc\":\"2.0\",\"method\":\"system.ping\"}",
                           "{\"jsonrpc\":\"2.0\",\"method\":\"no.such\",\"params\":[1]}"};
    for (int i = 0; i < 2; i++) {
        mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
        yyjson_doc *d = run(lines[i], &conn);
        CHECK(d == NULL);
        CHECK(g_last_rc == 1);
        CHECK(g_line.buf == NULL);
    }
}

/* "id": null is a request (JSON-RPC 2.0), not a notification: it gets a reply. */
static void
dispatch_null_id_replies(void)
{
    puts("dispatch_null_id_replies");
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    yyjson_doc *d =
        run("{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"system.ping\"}", &conn);
    CHECK(d != NULL);
    if (!d) return;
    CHECK(get(d, "result") != NULL);
    CHECK(yyjson_is_null(get(d, "id")));
    yyjson_doc_free(d);
}

static void
dispatch_nested_keys_ignored(void)
{
    puts("dispatch_nested_keys_ignored");
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    yyjson_doc *d = run("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"system.ping\","
                        "\"params\":{\"id\":9,\"method\":\"system.hello\","
                        "\"cmp_versions\":[\"1.0\"]}}",
                        &conn);
    CHECK(d != NULL);
    if (!d) return;
    CHECK(yyjson_get_sint(get(d, "id")) == 3);
    CHECK(yyjson_is_obj(get(d, "result")) && yyjson_obj_size(get(d, "result")) == 0);
    yyjson_doc_free(d);
}

static void
dispatch_hello_ok(void)
{
    puts("dispatch_hello_ok");
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 0};
    yyjson_doc *d = run("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.hello\","
                        "\"params\":{\"client_name\":\"t\",\"client_version\":\"0\","
                        "\"cmp_versions\":[\"0.9\",\"1.0\"]}}",
                        &conn);
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *r = get(d, "result");
    CHECK(strcmp(yyjson_get_str(yyjson_obj_get(r, "cmp_version")), "1.0") == 0);
    CHECK(strcmp(yyjson_get_str(yyjson_obj_get(r, "role")), "admin") == 0);
    CHECK(strcmp(yyjson_get_str(yyjson_obj_get(r, "endpoint_name")), "mqvpn-client") ==
          0);
    CHECK(strcmp(yyjson_get_str(yyjson_obj_get(r, "endpoint_version")),
                 g_core.endpoint_version) == 0);
    yyjson_val *caps = yyjson_obj_get(r, "capabilities");
    CHECK(yyjson_is_arr(caps) &&
          yyjson_arr_size(caps) == 4 /* status, paths, stats and events */);
    CHECK(conn.handshake_done == 1);
    yyjson_doc_free(d);
}

static void
dispatch_hello_incompatible(void)
{
    puts("dispatch_hello_incompatible");
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 0};
    yyjson_doc *d = run("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.hello\","
                        "\"params\":{\"cmp_versions\":[\"2.0\"]}}",
                        &conn);
    CHECK(d != NULL);
    if (d) {
        CHECK(err_code(d) == -32002);
        yyjson_val *sup = yyjson_obj_get(
            yyjson_obj_get(yyjson_obj_get(get(d, "error"), "data"), "details"),
            "supported");
        CHECK(yyjson_is_arr(sup) && yyjson_arr_size(sup) == 1);
        CHECK(sup && strcmp(yyjson_get_str(yyjson_arr_get_first(sup)), "1.0") == 0);
        yyjson_doc_free(d);
    }
    CHECK(conn.handshake_done == 0);

    d = run("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.hello\",\"params\":{}}",
            &conn);
    CHECK(d && err_code(d) == -32602);
    yyjson_doc_free(d);
    d = run("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.hello\","
            "\"params\":{\"cmp_versions\":\"1.0\"}}",
            &conn);
    CHECK(d && err_code(d) == -32602);
    yyjson_doc_free(d);
    CHECK(conn.handshake_done == 0);
}

static void
dispatch_hello_embedded_nul_version_rejected(void)
{
    puts("dispatch_hello_embedded_nul_version_rejected");
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 0};
    yyjson_doc *d = run("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.hello\","
                        "\"params\":{\"cmp_versions\":[\"1.0\\u0000junk\"]}}",
                        &conn);
    CHECK(d && err_code(d) == -32002);
    yyjson_doc_free(d);
    CHECK(conn.handshake_done == 0);
}

static void
dispatch_hello_idempotent(void)
{
    puts("dispatch_hello_idempotent");
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 0};
    const char *hello = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.hello\","
                        "\"params\":{\"cmp_versions\":[\"1.0\"]}}";
    for (int i = 0; i < 2; i++) {
        yyjson_doc *d = run(hello, &conn);
        CHECK(d && get(d, "result") != NULL);
        CHECK(conn.handshake_done == 1);
        yyjson_doc_free(d);
    }
}

static void
dispatch_hello_second_incompatible_still_ok(void)
{
    puts("dispatch_hello_second_incompatible_still_ok");
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 0};
    yyjson_doc *d = run("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.hello\","
                        "\"params\":{\"cmp_versions\":[\"1.0\"]}}",
                        &conn);
    CHECK(d && get(d, "result") != NULL);
    yyjson_doc_free(d);
    d = run("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"system.hello\","
            "\"params\":{\"cmp_versions\":[\"2.0\"]}}",
            &conn);
    CHECK(d && get(d, "result") != NULL && get(d, "error") == NULL);
    CHECK(conn.handshake_done == 1);
    yyjson_doc_free(d);
}

static int
h_unknown_code(mgmt_call_t *call, yyjson_mut_val **result)
{
    (void)call;
    (void)result;
    return 424242;
}

static void
dispatch_unknown_handler_code_is_internal_error(void)
{
    puts("dispatch_unknown_handler_code_is_internal_error");
    const mgmt_method_t tbl[] = {
        {"t.odd", NULL, 0, MGMT_ROLE_USER, h_unknown_code, 0, 0}};
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    yyjson_doc *d =
        run_ex(tbl, 1, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"t.odd\"}", &conn);
    CHECK(d && err_code(d) == -32603);
    CHECK(g_last_err_code == -32603);
    yyjson_val *nm =
        d ? yyjson_obj_get(yyjson_obj_get(get(d, "error"), "data"), "name") : NULL;
    CHECK(nm && strcmp(yyjson_get_str(nm), "MQVPN_CLIENT_INTERNAL_ERROR") == 0);
    yyjson_doc_free(d);
}

static void
dispatch_notification_line_shape(void)
{
    puts("dispatch_notification_line_shape");
    yyjson_mut_doc *md = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *params = yyjson_mut_obj(md);
    CHECK(md && params && yyjson_mut_obj_add_int(md, params, "a", 1));
    mgmt_line_t line = {0};
    CHECK(mgmt_rpc_notification_line(md, "event.x", params, &line) == 0);
    CHECK(line.buf && line.len > 1 && line.buf[line.len - 1] == '\n');
    CHECK(line.buf && memchr(line.buf, '\n', line.len) == line.buf + line.len - 1);
    yyjson_doc *d = line.buf ? yyjson_read(line.buf, line.len, YYJSON_READ_NOFLAG) : NULL;
    CHECK(d != NULL);
    if (d) {
        CHECK(strcmp(yyjson_get_str(get(d, "jsonrpc")), "2.0") == 0);
        CHECK(strcmp(yyjson_get_str(get(d, "method")), "event.x") == 0);
        yyjson_val *p = get(d, "params");
        CHECK(yyjson_is_obj(p) && yyjson_obj_size(p) == 1 &&
              yyjson_get_int(yyjson_obj_get(p, "a")) == 1);
        CHECK(get(d, "id") == NULL);
        yyjson_doc_free(d);
    }
    free(line.buf);
    yyjson_mut_doc_free(md);
}

static void
dispatch_handshake_required(void)
{
    puts("dispatch_handshake_required");
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 0};
    const char *ver = "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"system.version\"}";
    yyjson_doc *d = run(ver, &conn);
    CHECK(d && err_code(d) == -32001 && yyjson_get_sint(get(d, "id")) == 4);
    yyjson_doc_free(d);
    d = run("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.hello\","
            "\"params\":{\"cmp_versions\":[\"1.0\"]}}",
            &conn);
    CHECK(d && get(d, "result"));
    yyjson_doc_free(d);
    d = run(ver, &conn);
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *r = get(d, "result");
    CHECK(strcmp(yyjson_get_str(yyjson_obj_get(r, "cmp_version")), "1.0") == 0);
    CHECK(strcmp(yyjson_get_str(yyjson_obj_get(r, "endpoint_version")),
                 g_core.endpoint_version) == 0);
    yyjson_doc_free(d);
}

static void
dispatch_method_not_found(void)
{
    puts("dispatch_method_not_found");
    expect_err("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"rpc.x\"}", -32601, 1, 2);
    expect_err("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"no.such\"}", -32601, 1, 2);
}

static int
h_counts(mgmt_call_t *call, yyjson_mut_val **result)
{
    g_handler_calls++;
    *result = yyjson_mut_obj(call->doc);
    return 0;
}

static void
dispatch_role_denied_handler_not_called(void)
{
    puts("dispatch_role_denied_handler_not_called");
    const mgmt_method_t tbl[] = {{"t.admin", NULL, 1, MGMT_ROLE_ADMIN, h_counts, 0, 0}};
    const char *req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"t.admin\"}";
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_USER, .handshake_done = 1};
    g_handler_calls = 0;
    yyjson_doc *d = run_ex(tbl, 1, req, &conn);
    CHECK(d && err_code(d) == -32003);
    CHECK(g_handler_calls == 0);
    yyjson_doc_free(d);
    conn.role = MGMT_ROLE_ADMIN;
    d = run_ex(tbl, 1, req, &conn);
    CHECK(d && get(d, "result"));
    CHECK(g_handler_calls == 1);
    yyjson_doc_free(d);
    /* built-in table: a user-role connection may say hello (system.hello is USER). */
    mgmt_conn_state_t uc = {.role = MGMT_ROLE_USER, .handshake_done = 0};
    d = run("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.hello\","
            "\"params\":{\"cmp_versions\":[\"1.0\"]}}",
            &uc);
    CHECK(d && get(d, "result"));
    CHECK(d &&
          strcmp(yyjson_get_str(yyjson_obj_get(get(d, "result"), "role")), "user") == 0);
    yyjson_doc_free(d);
}

static void
dispatch_echoes_id_type(void)
{
    puts("dispatch_echoes_id_type");
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    yyjson_doc *d =
        run("{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"method\":\"system.ping\"}", &conn);
    CHECK(d && yyjson_is_str(get(d, "id")) &&
          strcmp(yyjson_get_str(get(d, "id")), "abc") == 0);
    yyjson_doc_free(d);
    d = run("{\"jsonrpc\":\"2.0\",\"id\":-5,\"method\":\"system.ping\"}", &conn);
    CHECK(d && yyjson_is_sint(get(d, "id")) && yyjson_get_sint(get(d, "id")) == -5);
    yyjson_doc_free(d);
    d = run(
        "{\"jsonrpc\":\"2.0\",\"id\":18446744073709551615,\"method\":\"system.ping\"}",
        &conn);
    CHECK(d && yyjson_is_uint(get(d, "id")) &&
          yyjson_get_uint(get(d, "id")) == UINT64_MAX);
    yyjson_doc_free(d);
    d = run("{\"jsonrpc\":\"2.0\",\"id\":\"\",\"method\":\"system.ping\"}", &conn);
    CHECK(d && yyjson_is_str(get(d, "id")) && yyjson_get_len(get(d, "id")) == 0);
    yyjson_doc_free(d);
}

static int
h_huge(mgmt_call_t *call, yyjson_mut_val **result)
{
    size_t n = 300 * 1024;
    char *s = malloc(n);
    if (!s) return CMP_E_INTERNAL_ERROR;
    memset(s, 'a', n);
    *result = yyjson_mut_obj(call->doc);
    yyjson_mut_obj_add_val(call->doc, *result, "s", yyjson_mut_strncpy(call->doc, s, n));
    free(s);
    return 0;
}

static void
dispatch_response_too_large(void)
{
    puts("dispatch_response_too_large");
    const mgmt_method_t tbl[] = {{"t.huge", NULL, 0, MGMT_ROLE_USER, h_huge, 0, 0}};
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    yyjson_doc *d =
        run_ex(tbl, 1, "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"t.huge\"}", &conn);
    CHECK(d != NULL);
    if (!d) return;
    CHECK(err_code(d) == -32000);
    CHECK(g_last_err_code == -32000);
    CHECK(yyjson_get_sint(get(d, "id")) == 8);
    CHECK(g_line.len <= 1024);
    yyjson_doc_free(d);
}

static const char k_esc[] = "q\"b\\c\x01\n";

static int
h_esc(mgmt_call_t *call, yyjson_mut_val **result)
{
    *result = yyjson_mut_obj(call->doc);
    yyjson_mut_obj_add_val(call->doc, *result, "s", yyjson_mut_strcpy(call->doc, k_esc));
    return 0;
}

static void
dispatch_string_escapes(void)
{
    puts("dispatch_string_escapes");
    const mgmt_method_t tbl[] = {{"t.esc", NULL, 0, MGMT_ROLE_USER, h_esc, 0, 0}};
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    yyjson_doc *d =
        run_ex(tbl, 1, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"t.esc\"}", &conn);
    CHECK(d != NULL);
    if (!d) return;
    CHECK(g_line.len > 1 && g_line.buf[g_line.len - 1] == '\n');
    CHECK(memchr(g_line.buf, '\n', g_line.len - 1) == NULL);
    yyjson_val *s = yyjson_obj_get(get(d, "result"), "s");
    CHECK(s && yyjson_get_len(s) == strlen(k_esc) &&
          strcmp(yyjson_get_str(s), k_esc) == 0);
    yyjson_doc_free(d);
}

static int
h_badutf8(mgmt_call_t *call, yyjson_mut_val **result)
{
    *result = yyjson_mut_obj(call->doc);
    yyjson_mut_obj_add_val(call->doc, *result, "s",
                           yyjson_mut_strcpy(call->doc, "\xff\xfe"));
    return 0;
}

static void
dispatch_invalid_utf8_is_internal_error(void)
{
    puts("dispatch_invalid_utf8_is_internal_error");
    const mgmt_method_t tbl[] = {{"t.bad", NULL, 0, MGMT_ROLE_USER, h_badutf8, 0, 0}};
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    yyjson_doc *d =
        run_ex(tbl, 1, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"t.bad\"}", &conn);
    CHECK(d && err_code(d) == -32603);
    CHECK(g_last_err_code == -32603);
    yyjson_doc_free(d);
}

static void
dispatch_exact_shape_ping(void)
{
    puts("dispatch_exact_shape_ping");
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    yyjson_doc *d =
        run("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.ping\"}", &conn);
    const char *want = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n";
    CHECK(g_line.len == strlen(want) && memcmp(g_line.buf, want, g_line.len) == 0);
    yyjson_doc_free(d);
}

static void
dispatch_table_sanity(void)
{
    puts("dispatch_table_sanity");
    size_t n = 0;
    const mgmt_method_t *t = mgmt_method_table(&n);
    CHECK(t != NULL && n == 16);
    for (size_t i = 0; t && i < n; i++) {
        CHECK(strncmp(t[i].name, "rpc.", 4) != 0);
        CHECK((t[i].requires_handshake == 0) == (strcmp(t[i].name, "system.hello") == 0));
        int session = strncmp(t[i].name, "session.", 8) == 0;
        CHECK(t[i].needs_control == session && t[i].mutating == session);
        CHECK(!session || (t[i].min_role == MGMT_ROLE_USER &&
                           strcmp(t[i].capability, "session") == 0));
    }
}

static void
test_method_names_unique(void)
{
    puts("test_method_names_unique");
    size_t n = 0;
    const mgmt_method_t *t = mgmt_method_table(&n);
    for (size_t i = 0; i < n; i++)
        for (size_t j = i + 1; j < n; j++)
            CHECK(strcmp(t[i].name, t[j].name) != 0);
}

static int
h_nop(mgmt_call_t *call, yyjson_mut_val **result)
{
    *result = yyjson_mut_obj(call->doc);
    return 0;
}

static void
test_capabilities_from_table(void)
{
    puts("test_capabilities_from_table");
    const mgmt_method_t t[] = {{"a", "x", 0, MGMT_ROLE_USER, h_nop, 0, 0},
                               {"b", "y", 0, MGMT_ROLE_USER, h_nop, 0, 0},
                               {"c", "x", 0, MGMT_ROLE_USER, h_nop, 0, 0},
                               {"d", NULL, 0, MGMT_ROLE_USER, h_nop, 0, 0}};
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *a = mgmt_capabilities(doc, &g_core, t, 4);
    CHECK(a && yyjson_mut_arr_size(a) == 2);
    CHECK(a && strcmp(yyjson_mut_get_str(yyjson_mut_arr_get(a, 0)), "x") == 0);
    CHECK(a && strcmp(yyjson_mut_get_str(yyjson_mut_arr_get(a, 1)), "y") == 0);
    yyjson_mut_doc_free(doc);
}

static int
ctl_noop(void *ctx)
{
    (void)ctx;
    return 0;
}

static int
ctl_noop_connect(void *ctx, const char *cfg_json, uint64_t *g, char *err, size_t errlen)
{
    (void)ctx, (void)cfg_json, (void)g, (void)err, (void)errlen;
    return 0;
}

static int
ctl_noop_reconnect(void *ctx, uint64_t *g)
{
    (void)ctx, (void)g;
    return 0;
}

static void
ctl_noop_flush(void *ctx)
{
    (void)ctx;
}

/* A row that needs a control is usable, and advertised, only when the core has one. */
static void
test_usable_needs_control(void)
{
    puts("test_usable_needs_control");
    const mgmt_method_t t[] = {
        {.name = "a", .capability = "x", .fn = h_nop},
        {.name = "b", .capability = "y", .fn = h_nop, .needs_control = 1}};
    static const mgmt_control_t ctl = {.connect = ctl_noop_connect,
                                       .disconnect = ctl_noop,
                                       .reconnect = ctl_noop_reconnect,
                                       .flush = ctl_noop_flush,
                                       .pending = ctl_noop};
    mgmt_core_t with = {.endpoint_version = "t", .control = &ctl};
    CHECK(mgmt_method_usable(&g_core, &t[0]) && !mgmt_method_usable(&g_core, &t[1]));
    CHECK(mgmt_method_usable(&with, &t[0]) && mgmt_method_usable(&with, &t[1]));
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *a = mgmt_capabilities(doc, &g_core, t, 2);
    CHECK(a && yyjson_mut_arr_size(a) == 1);
    a = mgmt_capabilities(doc, &with, t, 2);
    CHECK(a && yyjson_mut_arr_size(a) == 2);
    yyjson_mut_doc_free(doc);

    mgmt_conn_state_t conn = {.role = MGMT_ROLE_USER, .handshake_done = 1};
    yyjson_doc *d =
        run_ex(t, 2, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"b\"}", &conn);
    CHECK(d && err_code(d) == CMP_E_UNSUPPORTED);
    yyjson_doc_free(d);
}

static int
h_core_row(mgmt_call_t *call, yyjson_mut_val **result)
{
    g_handler_calls++;
    *result = yyjson_mut_obj(call->doc);
    return 0;
}

/* mgmt_dispatch_line and system.capabilities read the core's table; an explicit
 * table passed to mgmt_dispatch_line_ex wins over it. */
static void
test_core_method_table(void)
{
    puts("test_core_method_table");
    size_t nb = 0;
    const mgmt_method_t *builtin = mgmt_method_table(&nb);
    mgmt_method_t t[2] = {{.name = NULL},
                          {.name = "c.row", .capability = "zz", .fn = h_core_row}};
    t[0] = builtin[2]; /* system.capabilities */
    CHECK(strcmp(t[0].name, "system.capabilities") == 0);
    mgmt_core_t saved = g_core;
    g_core.methods = t;
    g_core.n_methods = 2;
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};

    g_handler_calls = 0;
    yyjson_doc *d = run("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"c.row\"}", &conn);
    CHECK(d && yyjson_is_obj(get(d, "result")) && g_handler_calls == 1);
    yyjson_doc_free(d);
    d = run("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"status.get\"}", &conn);
    CHECK(d && err_code(d) == CMP_E_METHOD_NOT_FOUND);
    yyjson_doc_free(d);
    d = run("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system.capabilities\"}", &conn);
    yyjson_val *caps = yyjson_obj_get(get(d, "result"), "capabilities");
    CHECK(d && yyjson_arr_size(caps) == 1 &&
          yyjson_equals_str(yyjson_arr_get_first(caps), "zz"));
    yyjson_doc_free(d);

    d = run_ex(builtin, nb, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"c.row\"}", &conn);
    CHECK(d && err_code(d) == CMP_E_METHOD_NOT_FOUND);
    yyjson_doc_free(d);
    g_core = saved;
}

static int
h_errbuf(mgmt_call_t *c, yyjson_mut_val **result)
{
    (void)result;
    snprintf(c->errbuf, sizeof(c->errbuf), "path %d not found", 7);
    c->err_msg = c->errbuf;
    return CMP_E_PATH_NOT_FOUND;
}

static void
test_handler_errbuf_message(void)
{
    puts("test_handler_errbuf_message");
    const mgmt_method_t tbl[] = {{"t.err", NULL, 0, MGMT_ROLE_USER, h_errbuf, 0, 0}};
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    yyjson_doc *d =
        run_ex(tbl, 1, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"t.err\"}", &conn);
    CHECK(d && err_code(d) == 1009);
    yyjson_val *m = d ? yyjson_obj_get(get(d, "error"), "message") : NULL;
    CHECK(m && strcmp(yyjson_get_str(m), "path 7 not found") == 0);
    yyjson_doc_free(d);
}

static int g_pi_rc;
static int64_t g_pi_out;

static int
h_param(mgmt_call_t *c, yyjson_mut_val **result)
{
    int req_flag;
    yyjson_val *f = yyjson_obj_get(c->params, "required");
    req_flag = f ? yyjson_get_bool(f) : 1;
    g_pi_out = -1;
    g_pi_rc = mgmt_param_i64(c, "handle", req_flag, &g_pi_out);
    if (g_pi_rc) return g_pi_rc;
    *result = yyjson_mut_obj(c->doc);
    return 0;
}

static void
expect_bad_param(const char *line)
{
    const mgmt_method_t tbl[] = {{"t.p", NULL, 0, MGMT_ROLE_USER, h_param, 0, 0}};
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    yyjson_doc *d = run_ex(tbl, 1, line, &conn);
    CHECK(d && err_code(d) == -32602);
    yyjson_val *p =
        d ? yyjson_obj_get(
                yyjson_obj_get(yyjson_obj_get(get(d, "error"), "data"), "details"),
                "param")
          : NULL;
    CHECK(p && strcmp(yyjson_get_str(p), "handle") == 0);
    yyjson_doc_free(d);
}

static void
test_param_i64(void)
{
    puts("test_param_i64");
    const mgmt_method_t tbl[] = {{"t.p", NULL, 0, MGMT_ROLE_USER, h_param, 0, 0}};
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    expect_bad_param("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"t.p\"}");
    expect_bad_param("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"t.p\",\"params\":{"
                     "\"handle\":\"7\"}}");
    expect_bad_param(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"t.p\",\"params\":{\"handle\":1.5}}");
    /* optional + absent: ok, *out untouched (h_param pre-sets -1) */
    yyjson_doc *d = run_ex(tbl, 1,
                           "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"t.p\",\"params\":{"
                           "\"required\":false}}",
                           &conn);
    CHECK(d && get(d, "result") && g_pi_rc == 0 && g_pi_out == -1);
    yyjson_doc_free(d);
    d = run_ex(
        tbl, 1,
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"t.p\",\"params\":{\"handle\":7,"
        "\"zzz\":1}}",
        &conn);
    CHECK(d && get(d, "result") && g_pi_rc == 0 && g_pi_out == 7);
    yyjson_doc_free(d);
}

/* rand_r is POSIX-only; an LCG gives the same bytes on every platform. */
static unsigned
next_rand(unsigned *s)
{
    *s = *s * 1103515245u + 12345u;
    return (*s >> 16) & 0x7fffu;
}

static void
dispatch_never_crashes_fuzzish(void)
{
    puts("dispatch_never_crashes_fuzzish");
    unsigned seed = 12345;
    for (int i = 0; i < 256; i++) {
        char buf[200];
        size_t len = (size_t)(next_rand(&seed) % 201);
        for (size_t k = 0; k < len; k++)
            buf[k] = (char)(next_rand(&seed) & 0xff);
        mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = (i & 1)};
        mgmt_line_t out = {0};
        int ec = 0;
        int rc = mgmt_dispatch_line(&g_core, &conn, buf, len, &out, &ec);
        CHECK(rc == 0 || rc == 1);
        if (rc == 0) {
            CHECK(out.len > 0 && out.buf[out.len - 1] == '\n');
            free(out.buf);
        }
    }
}

int
main(void)
{
    dispatch_batch_rejected();
    dispatch_parse_error();
    dispatch_invalid_envelope();
    dispatch_params_array_invalid();
    dispatch_notification_no_reply();
    dispatch_null_id_replies();
    dispatch_nested_keys_ignored();
    dispatch_hello_ok();
    dispatch_hello_incompatible();
    dispatch_hello_embedded_nul_version_rejected();
    dispatch_hello_idempotent();
    dispatch_hello_second_incompatible_still_ok();
    dispatch_unknown_handler_code_is_internal_error();
    dispatch_notification_line_shape();
    dispatch_handshake_required();
    dispatch_method_not_found();
    dispatch_role_denied_handler_not_called();
    dispatch_echoes_id_type();
    dispatch_response_too_large();
    dispatch_string_escapes();
    dispatch_invalid_utf8_is_internal_error();
    dispatch_exact_shape_ping();
    dispatch_table_sanity();
    test_method_names_unique();
    test_capabilities_from_table();
    test_usable_needs_control();
    test_core_method_table();
    test_handler_errbuf_message();
    test_param_i64();
    dispatch_never_crashes_fuzzish();
    free(g_line.buf);
    return g_failed ? 1 : 0;
}
