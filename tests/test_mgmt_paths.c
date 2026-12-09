// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#undef NDEBUG
#include "mgmt_dispatch.h"
#include "mgmt_fake_provider.h"
#include "cmp_error.h"
#include "cmp_proto.h"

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

static mgmt_line_t g_line;

/* Send one request through the built-in table; caller frees the doc. */
static yyjson_doc *
call(mgmt_core_t *core, const char *method, const char *params)
{
    char req[256];
    mgmt_conn_state_t conn = {.role = MGMT_ROLE_ADMIN, .handshake_done = 1};
    int ec = 0;
    if (params)
        snprintf(req, sizeof(req),
                 "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"%s\",\"params\":%s}", method,
                 params);
    else
        snprintf(req, sizeof(req), "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"%s\"}",
                 method);
    free(g_line.buf);
    memset(&g_line, 0, sizeof(g_line));
    if (mgmt_dispatch_line(core, &conn, req, strlen(req), &g_line, &ec) != 0) return NULL;
    return yyjson_read(g_line.buf, g_line.len, YYJSON_READ_NOFLAG);
}

static yyjson_val *
result_of(yyjson_doc *d)
{
    return yyjson_obj_get(yyjson_doc_get_root(d), "result");
}

static yyjson_val *
error_of(yyjson_doc *d)
{
    return yyjson_obj_get(yyjson_doc_get_root(d), "error");
}

static int64_t
err_code_of(yyjson_doc *d)
{
    return yyjson_get_sint(yyjson_obj_get(error_of(d), "code"));
}

static void
fake_init(mgmt_fake_t *f)
{
    memset(f, 0, sizeof(*f));
    f->state = MQVPN_STATE_ESTABLISHED;
    f->snap.now_ms = 1761219245000ULL;
    f->snap.process_uptime_ms = 1000;
    strcpy(f->snap.server_resolved, "203.0.113.10");
    f->snap.server_port = 443;
}

/* path i: handle h, name n, status s; stats row with the same handle and rtt */
static void
set_path(mgmt_fake_t *f, int i, int64_t h, const char *name, mqvpn_path_status_t s)
{
    f->paths[i].struct_size = sizeof(f->paths[i]);
    f->paths[i].handle = h;
    f->paths[i].status = s;
    snprintf(f->paths[i].name, sizeof(f->paths[i].name), "%s", name);
    f->path_stats[i].struct_size = sizeof(f->path_stats[i]);
    f->path_stats[i].handle = h;
}

static yyjson_val *
row_by_handle(yyjson_val *arr, int64_t h)
{
    size_t i, n;
    yyjson_val *x;
    yyjson_arr_foreach(arr, i, n, x)
    {
        if (yyjson_get_sint(yyjson_obj_get(x, "handle")) == h) return x;
    }
    return NULL;
}

static void
test_join_by_handle_not_index(void)
{
    puts("test_join_by_handle_not_index");
    mgmt_fake_t f;
    fake_init(&f);
    f.n_paths = 2;
    set_path(&f, 0, 3, "wlan0", MQVPN_PATH_ACTIVE);
    set_path(&f, 1, 5, "eth0", MQVPN_PATH_ACTIVE);
    /* path_stats and snapshot come back in the opposite order */
    f.path_stats[0].handle = 5;
    f.path_stats[0].stats.srtt_us = 5000;
    f.path_stats[0].stats.path_id = 50;
    f.path_stats[1].handle = 3;
    f.path_stats[1].stats.srtt_us = 18200;
    f.path_stats[1].stats.min_rtt_us = 14800;
    f.path_stats[1].stats.path_id = 30;
    f.snap.n_paths = 2;
    f.snap.paths[0].handle = 5;
    strcpy(f.snap.paths[0].iface, "ethernet-5");
    strcpy(f.snap.paths[0].local_address, "10.0.0.5:5000");
    f.snap.paths[1].handle = 3;
    strcpy(f.snap.paths[1].iface, "wifi-3");
    strcpy(f.snap.paths[1].local_address, "192.168.1.20:48124");
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = call(&core, "path.list", NULL);
    CHECK(d != NULL);
    if (!d) return;
    puts(g_line.buf);
    yyjson_val *a = yyjson_obj_get(result_of(d), "paths");
    CHECK(yyjson_arr_size(a) == 2);
    yyjson_val *r = row_by_handle(a, 3);
    CHECK(r != NULL);
    if (r) {
        CHECK(yyjson_get_uint(yyjson_obj_get(r, "path_id")) == 30);
        CHECK(yyjson_get_real(yyjson_obj_get(r, "srtt_ms")) == 18.2);
        CHECK(yyjson_get_real(yyjson_obj_get(r, "min_rtt_ms")) == 14.8);
        CHECK(strcmp(yyjson_get_str(yyjson_obj_get(r, "interface")), "wifi-3") == 0);
        CHECK(strcmp(yyjson_get_str(yyjson_obj_get(r, "local_address")),
                     "192.168.1.20:48124") == 0);
        CHECK(strcmp(yyjson_get_str(yyjson_obj_get(r, "remote_address")),
                     "203.0.113.10:443") == 0);
        CHECK(strcmp(yyjson_get_str(yyjson_obj_get(r, "state")), "active") == 0);
        CHECK(yyjson_is_null(yyjson_obj_get(r, "last_error")));
    }
    yyjson_doc_free(d);
}

/* last_error is null without a code, else the provider's code and message. */
static void
test_last_error(void)
{
    puts("test_last_error");
    mgmt_fake_t f;
    fake_init(&f);
    f.n_paths = 2;
    set_path(&f, 0, 3, "wlan0", MQVPN_PATH_PENDING);
    set_path(&f, 1, 5, "eth0", MQVPN_PATH_CLOSED);
    f.snap.n_paths = 2;
    f.snap.paths[0].handle = 3;
    f.snap.paths[1].handle = 5;
    f.snap.paths[1].last_error.code = 1016;
    strcpy(f.snap.paths[1].last_error.message, "interface lost its link");
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = call(&core, "path.list", NULL);
    CHECK(d != NULL);
    if (!d) return;
    puts(g_line.buf);
    yyjson_val *a = yyjson_obj_get(result_of(d), "paths");
    yyjson_val *r3 = row_by_handle(a, 3), *r5 = row_by_handle(a, 5);
    CHECK(r3 && yyjson_is_null(yyjson_obj_get(r3, "last_error")));
    yyjson_val *le = r5 ? yyjson_obj_get(r5, "last_error") : NULL;
    CHECK(yyjson_is_obj(le) && yyjson_obj_size(le) == 2);
    CHECK(yyjson_get_sint(yyjson_obj_get(le, "code")) == 1016);
    CHECK(yyjson_equals_str(yyjson_obj_get(le, "message"), "interface lost its link"));
    yyjson_doc_free(d);
}

static void
test_get_selects_handle_not_path_id(void)
{
    puts("test_get_selects_handle_not_path_id");
    mgmt_fake_t f;
    fake_init(&f);
    f.n_paths = 2;
    set_path(&f, 0, 3, "a", MQVPN_PATH_ACTIVE);
    set_path(&f, 1, 1, "b", MQVPN_PATH_ACTIVE);
    f.path_stats[0].stats.path_id = 1;
    f.path_stats[1].stats.path_id = 3;
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = call(&core, "path.get", "{\"handle\":3}");
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *r = result_of(d);
    CHECK(yyjson_get_sint(yyjson_obj_get(r, "handle")) == 3);
    CHECK(yyjson_get_uint(yyjson_obj_get(r, "path_id")) == 1);
    yyjson_doc_free(d);
}

static void
test_get_unknown_handle(void)
{
    puts("test_get_unknown_handle");
    mgmt_fake_t f;
    fake_init(&f);
    f.n_paths = 1;
    set_path(&f, 0, 3, "a", MQVPN_PATH_ACTIVE);
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = call(&core, "path.get", "{\"handle\":7}");
    CHECK(d != NULL);
    if (!d) return;
    CHECK(err_code_of(d) == 1009);
    CHECK(strcmp(yyjson_get_str(yyjson_obj_get(error_of(d), "message")),
                 "path 7 not found") == 0);
    yyjson_doc_free(d);
}

static void
test_get_bad_params(void)
{
    puts("test_get_bad_params");
    mgmt_fake_t f;
    fake_init(&f);
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    const char *p[] = {"{\"handle\":\"x\"}", NULL};
    for (int i = 0; i < 2; i++) {
        yyjson_doc *d = call(&core, "path.get", p[i]);
        CHECK(d != NULL);
        if (!d) continue;
        CHECK(err_code_of(d) == -32602);
        yyjson_val *det = yyjson_obj_get(yyjson_obj_get(error_of(d), "data"), "details");
        CHECK(strcmp(yyjson_get_str(yyjson_obj_get(det, "param")), "handle") == 0);
        yyjson_doc_free(d);
    }
}

static void
test_long_interface_names(void)
{
    puts("test_long_interface_names");
    mgmt_fake_t f;
    fake_init(&f);
    char ascii[101], ja[100];
    memset(ascii, 'a', 100);
    ascii[100] = '\0';
    for (int i = 0; i < 33; i++)
        memcpy(ja + i * 3, "\xE3\x81\x82", 3); /* U+3042 */
    ja[99] = '\0';
    f.n_paths = 2;
    set_path(&f, 0, 1, "x", MQVPN_PATH_ACTIVE);
    set_path(&f, 1, 2, "y", MQVPN_PATH_ACTIVE);
    f.snap.n_paths = 2;
    f.snap.paths[0].handle = 1;
    strcpy(f.snap.paths[0].iface, ascii);
    f.snap.paths[1].handle = 2;
    strcpy(f.snap.paths[1].iface, ja);
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = call(&core, "path.list", NULL);
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *a = yyjson_obj_get(result_of(d), "paths");
    yyjson_val *r1 = row_by_handle(a, 1), *r2 = row_by_handle(a, 2);
    CHECK(r1 && strcmp(yyjson_get_str(yyjson_obj_get(r1, "interface")), ascii) == 0);
    CHECK(r2 && strcmp(yyjson_get_str(yyjson_obj_get(r2, "interface")), ja) == 0);
    yyjson_doc_free(d);
}

static void
test_interface_fallback(void)
{
    puts("test_interface_fallback");
    mgmt_fake_t f;
    fake_init(&f);
    f.n_paths = 1;
    set_path(&f, 0, 4, "eth9", MQVPN_PATH_ACTIVE);
    f.snap.n_paths = 1;
    f.snap.paths[0].handle = 99;
    strcpy(f.snap.paths[0].iface, "other");
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = call(&core, "path.get", "{\"handle\":4}");
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *r = result_of(d);
    CHECK(strcmp(yyjson_get_str(yyjson_obj_get(r, "interface")), "eth9") == 0);
    CHECK(yyjson_is_null(yyjson_obj_get(r, "local_address")));
    yyjson_doc_free(d);
}

static void
test_closed_path_stays(void)
{
    puts("test_closed_path_stays");
    mgmt_fake_t f;
    fake_init(&f);
    f.n_paths = 2;
    set_path(&f, 0, 1, "eth0", MQVPN_PATH_ACTIVE);
    set_path(&f, 1, 2, "usb0", MQVPN_PATH_CLOSED);
    f.snap.n_paths = 1;
    f.snap.paths[0].handle = 2;
    strcpy(f.snap.paths[0].iface, "usb0");
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = call(&core, "path.list", NULL);
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *a = yyjson_obj_get(result_of(d), "paths");
    CHECK(yyjson_arr_size(a) == 2);
    yyjson_val *r = row_by_handle(a, 2);
    CHECK(r && strcmp(yyjson_get_str(yyjson_obj_get(r, "state")), "closed") == 0);
    CHECK(r && strcmp(yyjson_get_str(yyjson_obj_get(r, "interface")), "usb0") == 0);
    yyjson_doc_free(d);
}

static void
test_list_no_client(void)
{
    puts("test_list_no_client");
    mgmt_fake_t f;
    fake_init(&f);
    f.rc_paths = MGMT_PROV_UNAVAILABLE;
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = call(&core, "path.list", NULL);
    CHECK(d != NULL);
    if (d) {
        CHECK(err_code_of(d) == 1000);
        yyjson_doc_free(d);
    }
    d = call(&core, "path.get", "{\"handle\":1}");
    CHECK(d != NULL);
    if (d) {
        CHECK(err_code_of(d) == 1000);
        yyjson_doc_free(d);
    }
    d = call(&core, "status.get", NULL);
    CHECK(d != NULL);
    if (d) {
        yyjson_val *r = result_of(d);
        CHECK(r != NULL);
        CHECK(yyjson_is_arr(yyjson_obj_get(r, "paths")));
        CHECK(yyjson_arr_size(yyjson_obj_get(r, "paths")) == 0);
        yyjson_doc_free(d);
    }
}

static void
test_status_size_8_paths(void)
{
    puts("test_status_size_8_paths");
    mgmt_fake_t f;
    fake_init(&f);
    f.n_paths = MQVPN_MAX_PATHS;
    f.snap.n_paths = MQVPN_MAX_PATHS;
    for (int i = 0; i < MQVPN_MAX_PATHS; i++) {
        set_path(&f, i, i + 1, "p", MQVPN_PATH_ACTIVE);
        f.snap.paths[i].handle = i + 1;
        memset(f.snap.paths[i].iface, 'a' + i, MGMT_IFACE_UTF8_MAX - 1);
        strcpy(f.snap.paths[i].local_address, "192.168.100.200:65535");
    }
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = call(&core, "status.get", NULL);
    CHECK(d != NULL);
    if (!d) return;
    CHECK(g_line.len < CMP_MAX_RESPONSE_LINE);
    CHECK(result_of(d) != NULL);
    CHECK(yyjson_arr_size(yyjson_obj_get(result_of(d), "paths")) == 8);
    printf("status.get 8 paths: %zu bytes\n", g_line.len);
    yyjson_doc_free(d);
}

static void
test_status_counts(void)
{
    puts("test_status_counts");
    mgmt_fake_t f;
    fake_init(&f);
    f.n_paths = 4;
    set_path(&f, 0, 1, "a", MQVPN_PATH_ACTIVE);
    set_path(&f, 1, 2, "b", MQVPN_PATH_ACTIVE);
    set_path(&f, 2, 3, "c", MQVPN_PATH_STANDBY);
    set_path(&f, 3, 4, "d", MQVPN_PATH_CLOSED);
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = call(&core, "status.get", NULL);
    CHECK(d != NULL);
    if (!d) return;
    yyjson_val *mp = yyjson_obj_get(result_of(d), "multipath");
    CHECK(yyjson_get_sint(yyjson_obj_get(mp, "configured_path_count")) == 4);
    CHECK(yyjson_get_sint(yyjson_obj_get(mp, "active_path_count")) == 2);
    CHECK(yyjson_get_sint(yyjson_obj_get(mp, "standby_path_count")) == 1);
    CHECK(yyjson_arr_size(yyjson_obj_get(result_of(d), "paths")) == 4);
    yyjson_doc_free(d);
}

static void
test_invalid_utf8_names(void)
{
    puts("test_invalid_utf8_names");
    static const char *const bad[] = {"\xff\xfe", "\xe3\x82", "\x83\x43"};
    for (size_t b = 0; b < sizeof(bad) / sizeof(bad[0]); b++) {
        /* (a) bad snapshot iface, no raw name to fall back on; (b) bad raw name only */
        for (int via_snap = 0; via_snap < 2; via_snap++) {
            mgmt_fake_t f;
            fake_init(&f);
            f.n_paths = 1;
            set_path(&f, 0, 4, via_snap ? "" : bad[b], MQVPN_PATH_ACTIVE);
            f.path_stats[0].stats.srtt_us = 7000;
            if (via_snap) {
                f.snap.n_paths = 1;
                f.snap.paths[0].handle = 4;
                strcpy(f.snap.paths[0].iface, bad[b]);
                strcpy(f.snap.paths[0].local_address, bad[b]);
            }
            mgmt_core_t core = {.endpoint_version = "t",
                                .provider = mgmt_fake_provider(&f)};
            yyjson_doc *d = call(&core, "path.list", NULL);
            CHECK(d != NULL && result_of(d) != NULL);
            if (!d || !result_of(d)) continue;
            yyjson_val *row = row_by_handle(yyjson_obj_get(result_of(d), "paths"), 4);
            CHECK(row != NULL);
            if (row) {
                CHECK(strcmp(yyjson_get_str(yyjson_obj_get(row, "interface")), "") == 0);
                CHECK(yyjson_is_null(yyjson_obj_get(row, "local_address")));
                CHECK(strcmp(yyjson_get_str(yyjson_obj_get(row, "state")), "active") ==
                      0);
                CHECK(yyjson_get_real(yyjson_obj_get(row, "srtt_ms")) == 7.0);
                CHECK(strcmp(yyjson_get_str(yyjson_obj_get(row, "remote_address")),
                             "203.0.113.10:443") == 0);
            }
            yyjson_doc_free(d);
        }
    }
    /* a bad snapshot iface falls back to a valid raw name */
    mgmt_fake_t f;
    fake_init(&f);
    f.n_paths = 1;
    set_path(&f, 0, 4, "eth9", MQVPN_PATH_ACTIVE);
    f.snap.n_paths = 1;
    f.snap.paths[0].handle = 4;
    strcpy(f.snap.paths[0].iface, "\xff");
    mgmt_core_t core = {.endpoint_version = "t", .provider = mgmt_fake_provider(&f)};
    yyjson_doc *d = call(&core, "path.get", "{\"handle\":4}");
    CHECK(d != NULL && result_of(d) != NULL);
    if (d && result_of(d))
        CHECK(strcmp(yyjson_get_str(yyjson_obj_get(result_of(d), "interface")), "eth9") ==
              0);
    yyjson_doc_free(d);
    /* a bad resolved address reads as no remote */
    strcpy(f.snap.server_resolved, "\xff");
    d = call(&core, "path.get", "{\"handle\":4}");
    CHECK(d != NULL && result_of(d) != NULL);
    if (d && result_of(d))
        CHECK(yyjson_is_null(yyjson_obj_get(result_of(d), "remote_address")));
    yyjson_doc_free(d);
}

static void
test_utf8_valid(void)
{
    puts("test_utf8_valid");
    CHECK(mgmt_utf8_valid(""));
    CHECK(mgmt_utf8_valid("eth0"));
    CHECK(mgmt_utf8_valid("\xc3\xa9"));          /* U+00E9 */
    CHECK(mgmt_utf8_valid("\xe3\x82\xa4"));      /* U+30A4 */
    CHECK(mgmt_utf8_valid("\xf0\x9f\x98\x80"));  /* U+1F600 */
    CHECK(mgmt_utf8_valid("\xf4\x8f\xbf\xbf"));  /* U+10FFFF */
    CHECK(!mgmt_utf8_valid("\xc0\xaf"));         /* overlong */
    CHECK(!mgmt_utf8_valid("\xe0\x80\xaf"));     /* overlong */
    CHECK(!mgmt_utf8_valid("\xed\xa0\x80"));     /* surrogate */
    CHECK(!mgmt_utf8_valid("\xf4\x90\x80\x80")); /* > U+10FFFF */
    CHECK(!mgmt_utf8_valid("\x80"));             /* lone continuation */
    CHECK(!mgmt_utf8_valid("\xff"));
    CHECK(!mgmt_utf8_valid("ab\xe3\x82"));   /* truncated tail */
    CHECK(!mgmt_utf8_valid("\xf0\x9f\x98")); /* truncated 4-byte */
}

int
main(void)
{
    test_join_by_handle_not_index();
    test_last_error();
    test_get_selects_handle_not_path_id();
    test_get_unknown_handle();
    test_get_bad_params();
    test_long_interface_names();
    test_interface_fallback();
    test_closed_path_stays();
    test_list_no_client();
    test_status_size_8_paths();
    test_status_counts();
    test_invalid_utf8_names();
    test_utf8_valid();
    free(g_line.buf);
    return g_failed ? 1 : 0;
}
