// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "ctl_cmd.h"

#include "cmp_error.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_TYPES 16
#define PAGE_SIZE 100
/* --follow waits without a limit; the socket wait is renewed at this interval. */
#define FOLLOW_WAIT_MS 60000

typedef struct {
    uint64_t since;
    const char *types[MAX_TYPES];
    int ntypes;
    int follow;
} events_args_t;

/* events.list accepts type patterns of 1..47 bytes */
#define TYPE_PATTERN_MAX 47

/* The request writer refuses invalid UTF-8; ask it first so the user gets a usage error.
 */
static int
utf8_valid(const char *s)
{
    yyjson_mut_doc *d = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *v = d ? yyjson_mut_str(d, s) : NULL;
    char *out = v ? yyjson_mut_val_write_opts(v, 0, NULL, NULL, NULL) : NULL;
    free(out);
    yyjson_mut_doc_free(d);
    return out != NULL;
}

static int
parse_args(int argc, char **argv, events_args_t *a)
{
    memset(a, 0, sizeof(*a));
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--follow") == 0) {
            a->follow = 1;
        } else if (strcmp(argv[i], "--since") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            char *end;
            errno = 0;
            /* strtoull accepts a sign: only digits are a sequence number */
            if (*v < '0' || *v > '9') return -1;
            a->since = strtoull(v, &end, 10);
            if (*end || errno) return -1;
        } else if (strcmp(argv[i], "--type") == 0 && i + 1 < argc) {
            if (a->ntypes >= MAX_TYPES) return -1;
            size_t len = strlen(argv[i + 1]);
            if (len < 1 || len > TYPE_PATTERN_MAX || !utf8_valid(argv[i + 1])) return -1;
            a->types[a->ntypes++] = argv[++i];
        } else {
            return -1;
        }
    }
    return 0;
}

static int
write_failed(const ctl_opts_t *o)
{
    ctl_emit_error(o, CMP_E_INTERNAL_ERROR, "cannot write output", NULL);
    return 1;
}

/* Text: "TIMESTAMP SEVERITY TYPE MESSAGE", plus ": " and data.last_error.message
 * when the event has one (the desktop app shows an event the same way), plus
 * " (INTERFACE)" for path events.
 * json: the record itself. One line, flushed. 0 = ok, 1 = stdout failed. */
static int
print_event(const ctl_opts_t *o, yyjson_val *ev)
{
    int bad;
    if (o->json) {
        char *out = yyjson_val_write_opts(ev, 0, NULL, NULL, NULL);
        if (!out) return write_failed(o);
        bad = fprintf(stdout, "%s\n", out) < 0;
        free(out);
    } else {
        const char *f[4];
        static const char *const keys[4] = {"timestamp", "severity", "type", "message"};
        for (int i = 0; i < 4; i++) {
            f[i] = yyjson_get_str(yyjson_obj_get(ev, keys[i]));
            if (!f[i]) f[i] = "-";
        }
        yyjson_val *data = yyjson_obj_get(ev, "data");
        const char *ifc = yyjson_get_str(yyjson_obj_get(data, "interface"));
        const char *why =
            yyjson_get_str(yyjson_obj_get(yyjson_obj_get(data, "last_error"), "message"));
        bad = fprintf(stdout, "%s %s %s %s", f[0], f[1], f[2], f[3]) < 0;
        if (!bad && why) bad = fprintf(stdout, ": %s", why) < 0;
        if (!bad && ifc && *ifc && strncmp(f[2], "path.", 5) == 0)
            bad = fprintf(stdout, " (%s)", ifc) < 0;
        if (!bad) bad = fputc('\n', stdout) == EOF;
    }
    return (bad || fflush(stdout) != 0) ? write_failed(o) : 0;
}

static int
add_types(yyjson_mut_doc *d, yyjson_mut_val *p, const events_args_t *a)
{
    if (a->ntypes == 0) return 0;
    yyjson_mut_val *arr = yyjson_mut_arr(d);
    if (!arr || !yyjson_mut_obj_add_val(d, p, "types", arr)) return -1;
    for (int i = 0; i < a->ntypes; i++)
        if (!yyjson_mut_arr_add_str(d, arr, a->types[i])) return -1;
    return 0;
}

static int
oom(const ctl_opts_t *o)
{
    ctl_emit_error(o, CMP_E_INTERNAL_ERROR, "out of memory", NULL);
    return 1;
}

/* events.list until a page comes back empty. Each event is passed to print_event, or
 * with merged != NULL (--json without --follow) copied into it. *last = the last
 * sequence seen, *oldest / *latest = the endpoint's bounds. */
static int
read_all(const ctl_opts_t *o, ctl_sock_t *s, const events_args_t *a, yyjson_mut_doc *md,
         yyjson_mut_val *merged, uint64_t *last, uint64_t *oldest, uint64_t *latest,
         int *any)
{
    uint64_t since = a->since;
    *any = 0;
    *last = since;
    for (;;) {
        yyjson_mut_doc *pd = yyjson_mut_doc_new(NULL);
        yyjson_mut_val *p = pd ? yyjson_mut_obj(pd) : NULL;
        if (!p || !yyjson_mut_obj_add_uint(pd, p, "since", since) ||
            !yyjson_mut_obj_add_uint(pd, p, "limit", PAGE_SIZE) || add_types(pd, p, a)) {
            yyjson_mut_doc_free(pd);
            return oom(o);
        }
        ctl_reply_t r;
        int rc = ctl_session_call(o, s, "events.list", pd, p, &r);
        yyjson_mut_doc_free(pd);
        if (rc != 0) return rc;

        yyjson_val *evs = yyjson_obj_get(r.result, "events");
        if (!yyjson_is_arr(evs) ||
            !yyjson_is_uint(yyjson_obj_get(r.result, "oldest_sequence")) ||
            !yyjson_is_uint(yyjson_obj_get(r.result, "latest_sequence"))) {
            ctl_emit_error(o, CMP_E_PROTOCOL_INCOMPATIBLE,
                           "invalid reply from the client", NULL);
            ctl_reply_free(&r);
            return 9;
        }
        if (!*any) *oldest = yyjson_get_uint(yyjson_obj_get(r.result, "oldest_sequence"));
        *latest = yyjson_get_uint(yyjson_obj_get(r.result, "latest_sequence"));
        if (yyjson_arr_size(evs) == 0) {
            ctl_reply_free(&r);
            return 0;
        }
        size_t idx, max;
        yyjson_val *ev;
        yyjson_arr_foreach(evs, idx, max, ev)
        {
            yyjson_val *sq = yyjson_obj_get(ev, "sequence");
            if (!yyjson_is_uint(sq) || yyjson_get_uint(sq) <= since) { /* no progress */
                ctl_emit_error(o, CMP_E_PROTOCOL_INCOMPATIBLE,
                               "invalid reply from the client", NULL);
                ctl_reply_free(&r);
                return 9;
            }
            since = *last = yyjson_get_uint(sq);
            *any = 1;
            if (merged) {
                yyjson_mut_val *c = yyjson_val_mut_copy(md, ev);
                if (!c || !yyjson_mut_arr_add_val(merged, c)) {
                    ctl_reply_free(&r);
                    return oom(o);
                }
            } else if (print_event(o, ev) != 0) {
                ctl_reply_free(&r);
                return 1;
            }
        }
        ctl_reply_free(&r);
    }
}

static char *
overflow_json(uint64_t dropped)
{
    yyjson_mut_doc *d = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = d ? yyjson_mut_obj(d) : NULL;
    yyjson_mut_val *in = d ? yyjson_mut_obj(d) : NULL;
    char *out = NULL;
    if (in && yyjson_mut_obj_add_uint(d, in, "dropped_events", dropped) &&
        yyjson_mut_obj_add_val(d, root, "overflow", in)) {
        yyjson_mut_doc_set_root(d, root);
        out = yyjson_mut_write_opts(d, 0, NULL, NULL, NULL);
    }
    yyjson_mut_doc_free(d);
    return out;
}

/* events.subscribe on the connection that did the list, since = the last sequence
 * printed, so nothing is missed or repeated. After this no request is sent. */
static int
follow(const ctl_opts_t *o, ctl_sock_t *s, const events_args_t *a, uint64_t last)
{
    yyjson_mut_doc *pd = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *p = pd ? yyjson_mut_obj(pd) : NULL;
    if (!p || !yyjson_mut_obj_add_uint(pd, p, "since", last) || add_types(pd, p, a)) {
        yyjson_mut_doc_free(pd);
        return oom(o);
    }
    ctl_reply_t r;
    int rc = ctl_session_call(o, s, "events.subscribe", pd, p, &r);
    yyjson_mut_doc_free(pd);
    if (rc != 0) return rc;
    yyjson_val *sid = yyjson_obj_get(r.result, "stream_id");
    if (!yyjson_is_uint(sid)) {
        ctl_emit_error(o, CMP_E_PROTOCOL_INCOMPATIBLE, "invalid reply from the client",
                       NULL);
        ctl_reply_free(&r);
        return 9;
    }
    uint64_t stream_id = yyjson_get_uint(sid);
    ctl_reply_free(&r);

    for (;;) {
        yyjson_doc *doc = NULL;
        const char *method = NULL;
        yyjson_val *params = NULL;
        ctl_sock_err_t se = CTL_SOCK_OK;
        int st =
            ctl_rpc_read_notification(s, FOLLOW_WAIT_MS, &doc, &method, &params, &se);
        if (st == CTL_RPC_E_TIMEOUT) continue;
        if (st == CTL_RPC_E_PROTOCOL) {
            ctl_emit_error(o, CMP_E_PROTOCOL_INCOMPATIBLE, "invalid notification", NULL);
            return 9;
        }
        if (st != CTL_RPC_OK) {
            ctl_emit_error(o, CMP_E_UNAVAILABLE,
                           se == CTL_SOCK_E_EOF ? "endpoint closed the connection"
                                                : "connection to the client failed",
                           NULL);
            return 1;
        }
        yyjson_val *id = yyjson_obj_get(params, "stream_id");
        int out = 0;
        if (yyjson_is_uint(id) && yyjson_get_uint(id) == stream_id) {
            if (strcmp(method, "events.notify") == 0) {
                yyjson_val *ev = yyjson_obj_get(params, "event");
                if (yyjson_is_obj(ev)) out = print_event(o, ev);
            } else if (strcmp(method, "stream.overflow") == 0) {
                uint64_t n = 0;
                yyjson_val *dv = yyjson_obj_get(params, "dropped_events");
                if (yyjson_is_uint(dv)) n = yyjson_get_uint(dv);
                int bad;
                if (o->json) {
                    char *line = overflow_json(n);
                    bad =
                        !line || fprintf(stdout, "%s\n", line) < 0 || fflush(stdout) != 0;
                    free(line);
                } else {
                    bad = fprintf(stderr, "mqvpnctl: %" PRIu64 " events were dropped\n",
                                  n) < 0;
                }
                if (bad) out = write_failed(o);
            }
        }
        yyjson_doc_free(doc);
        if (out) return out;
    }
}

int
ctl_cmd_events(const ctl_opts_t *o, int argc, char **argv)
{
    events_args_t a;
    if (parse_args(argc, argv, &a) != 0) return -1;

    ctl_sock_t s;
    ctl_reply_t hello;
    int rc = ctl_session_open(o, &s, &hello);
    if (rc != 0) return rc;
    ctl_reply_free(&hello);

    uint64_t last = 0, oldest = 0, latest = 0;
    int any = 0;
    yyjson_mut_doc *md = NULL;
    yyjson_mut_val *root = NULL, *arr = NULL;
    if (o->json && !a.follow) {
        md = yyjson_mut_doc_new(NULL);
        root = md ? yyjson_mut_obj(md) : NULL;
        arr = md ? yyjson_mut_arr(md) : NULL;
        if (!arr) {
            yyjson_mut_doc_free(md);
            ctl_sock_close(&s);
            return oom(o);
        }
    }
    rc = read_all(o, &s, &a, md, arr, &last, &oldest, &latest, &any);
    if (rc == 0 && md) {
        yyjson_mut_doc_set_root(md, root);
        if (!yyjson_mut_obj_add_str(md, root, "schema_version", "1.0") ||
            !yyjson_mut_obj_add_val(md, root, "events", arr) ||
            !yyjson_mut_obj_add_uint(md, root, "oldest_sequence", oldest) ||
            !yyjson_mut_obj_add_uint(md, root, "latest_sequence", latest)) {
            rc = oom(o);
        } else {
            char *out = yyjson_mut_write_opts(md, 0, NULL, NULL, NULL);
            if (!out)
                rc = oom(o);
            else {
                if (fprintf(stdout, "%s\n", out) < 0) rc = write_failed(o);
                free(out);
            }
        }
    } else if (rc == 0 && a.follow) {
        rc = follow(o, &s, &a, last);
    }
    yyjson_mut_doc_free(md);
    ctl_sock_close(&s);
    return rc;
}
