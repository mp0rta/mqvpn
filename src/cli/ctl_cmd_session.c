// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "ctl_cmd.h"

#include "cmp_error.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WAIT_TOTAL_MS_DEFAULT 30000
#define WAIT_INTERVAL_MS      200
/* The most a --config file may hold, and the most its config may take as sent:
 * yyjson writes it again, and that can be longer than the file (1e9 is sent as
 * 1000000000.0). Bounding what is sent leaves room for the rest of the request
 * in one 64 KiB request line. */
#define CONFIG_MAX (60 * 1024)

typedef struct {
    const ctl_opts_t *o;
    int done;
    int rc;
} settle_t;

static void
emit_last_error(const ctl_opts_t *o, yyjson_val *status_result, int retrying)
{
    yyjson_val *le =
        yyjson_obj_get(yyjson_obj_get(status_result, "session"), "last_error");
    int code = CMP_E_UNAVAILABLE;
    json_get_int(yyjson_obj_get(le, "code"), &code);
    const char *msg = yyjson_get_str(yyjson_obj_get(le, "message"));
    if (!msg) msg = cmp_error_message(code);
    if (!msg) msg = "connection failed";
    if (!retrying || o->json) {
        ctl_emit_error(o, code, msg, NULL);
        return;
    }
    char text[256];
    snprintf(text, sizeof(text), "%s; the client keeps retrying", msg);
    ctl_emit_error(o, code, text, NULL);
}

static int
settle_round(yyjson_val *status_result, void *arg)
{
    settle_t *w = arg;
    ctl_wait_verdict_t v = ctl_session_wait_verdict(status_result);
    switch (v) {
    case CTL_WAIT_PENDING: return 0;
    case CTL_WAIT_CONNECTED:
        if (!w->o->json) {
            printf("State: connected\n");
            w->rc = 0;
        } else if ((w->rc = ctl_print_result_json(status_result)) != 0) {
            ctl_emit_error(w->o, CMP_E_INTERNAL_ERROR, "out of memory", NULL);
        }
        break;
    case CTL_WAIT_FAILED:
    case CTL_WAIT_FAILED_RETRYING:
        emit_last_error(w->o, status_result, v == CTL_WAIT_FAILED_RETRYING);
        w->rc = 6;
        break;
    case CTL_WAIT_CANCELLED:
        ctl_emit_error(w->o, CMP_E_NOT_CONNECTED, "cancelled", NULL);
        w->rc = 6;
        break;
    }
    w->done = 1;
    return 1;
}

/* method, then (settle) status.get until the session settles. With settle, every
 * step shares one deadline: --timeout or WAIT_TOTAL_MS_DEFAULT from now. pdoc stays
 * the caller's. */
static int
run(const ctl_opts_t *opts, const char *method, yyjson_mut_doc *pdoc,
    yyjson_mut_val *params, int settle)
{
    ctl_opts_t so = *opts;
    const ctl_opts_t *o = &so;
    if (settle)
        so.deadline_ms =
            ctl_sock_now_ms() +
            (so.timeout_ms_override ? so.timeout_ms_override : WAIT_TOTAL_MS_DEFAULT);
    ctl_sock_t s;
    ctl_reply_t r;
    int rc = ctl_session_open(o, &s, &r);
    if (rc != 0) return rc;
    ctl_reply_free(&r);
    rc = ctl_session_call(o, &s, method, pdoc, params, &r);
    if (rc == 0) {
        if (!settle && o->json && (rc = ctl_print_result_json(r.result)) != 0)
            ctl_emit_error(o, CMP_E_INTERNAL_ERROR, "out of memory", NULL);
        ctl_reply_free(&r);
    }
    if (rc == 0 && settle) {
        settle_t w = {o, 0, 0};
        rc = ctl_status_poll(o, &s, WAIT_INTERVAL_MS, so.deadline_ms, settle_round, &w);
        if (w.done) rc = w.rc;
    }
    ctl_sock_close(&s);
    return rc;
}

/* The file as a JSON object, or NULL with the error printed. Caller frees. */
static yyjson_doc *
read_config(const ctl_opts_t *o, const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        ctl_emit_error(o, CMP_E_INVALID_PARAMS, "cannot read the config file", NULL);
        return NULL;
    }
    char *buf = malloc(CONFIG_MAX + 1);
    size_t n = buf ? fread(buf, 1, CONFIG_MAX + 1, f) : 0;
    int err = ferror(f);
    fclose(f);
    yyjson_doc *d = NULL;
    char *sent = NULL;
    int ok = 0;
    if (!buf)
        ctl_emit_error(o, CMP_E_INTERNAL_ERROR, "out of memory", NULL);
    else if (err)
        ctl_emit_error(o, CMP_E_INVALID_PARAMS, "cannot read the config file", NULL);
    else if (n > CONFIG_MAX)
        ctl_emit_error(o, CMP_E_INVALID_PARAMS, "config file is too large", NULL);
    else if (!(d = yyjson_read(buf, n, 0)) || !yyjson_is_obj(yyjson_doc_get_root(d)))
        ctl_emit_error(o, CMP_E_INVALID_PARAMS, "config file is not a JSON object", NULL);
    else if (!(sent = yyjson_write(d, 0, &n))) /* the config as the request carries it */
        ctl_emit_error(o, CMP_E_INTERNAL_ERROR, "out of memory", NULL);
    else if (n > CONFIG_MAX)
        ctl_emit_error(o, CMP_E_INVALID_PARAMS, "config file is too large", NULL);
    else
        ok = 1;
    free(sent);
    free(buf);
    if (ok) return d;
    yyjson_doc_free(d);
    return NULL;
}

int
ctl_cmd_connect(const ctl_opts_t *o, int argc, char **argv)
{
    const char *file = NULL;
    int settle = 1;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--no-wait") == 0)
            settle = 0;
        else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc && !file)
            file = argv[++i];
        else
            return -1;
    }
    if (!file) return run(o, "session.connect", NULL, NULL, settle);

    yyjson_doc *cfg = read_config(o, file);
    if (!cfg) return 2;
    yyjson_mut_doc *pdoc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *params = pdoc ? yyjson_mut_obj(pdoc) : NULL;
    int rc;
    if (params &&
        yyjson_mut_obj_add_val(pdoc, params, "config",
                               yyjson_val_mut_copy(pdoc, yyjson_doc_get_root(cfg)))) {
        rc = run(o, "session.connect", pdoc, params, settle);
    } else {
        ctl_emit_error(o, CMP_E_INTERNAL_ERROR, "out of memory", NULL);
        rc = 1;
    }
    yyjson_mut_doc_free(pdoc);
    yyjson_doc_free(cfg);
    return rc;
}

int
ctl_cmd_disconnect(const ctl_opts_t *o, int argc, char **argv)
{
    (void)argv;
    if (argc != 0) return -1;
    return run(o, "session.disconnect", NULL, NULL, 0);
}

int
ctl_cmd_reconnect(const ctl_opts_t *o, int argc, char **argv)
{
    if (argc > 1 || (argc == 1 && strcmp(argv[0], "--no-wait") != 0)) return -1;
    return run(o, "session.reconnect", NULL, NULL, argc == 0);
}
