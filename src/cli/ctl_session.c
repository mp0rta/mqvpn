// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "ctl_cmd.h"

#include "cmp_endpoint.h"
#include "cmp_error.h"
#include "cmp_proto.h"

#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Maps a failed call onto the CLI exit codes (remote errors pass through) and returns
 * the exit code. */
static int
fail(const ctl_opts_t *o, ctl_rpc_status_t st, ctl_sock_err_t se, ctl_reply_t *reply,
     const char *what)
{
    char msg[CMP_ENDPOINT_MAX + 96];
    int code;
    if (st == CTL_RPC_E_REMOTE) {
        ctl_emit_error(o, reply->error_code, "remote error", reply->error);
        return ctl_exit_code_for(st, se, reply->error_code);
    }
    switch (st) {
    case CTL_RPC_E_CONNECT:
        if (se == CTL_SOCK_E_ACCESS) {
            code = CMP_E_PERMISSION_DENIED;
            snprintf(msg, sizeof(msg), "permission denied connecting to %s", what);
        } else if (se == CTL_SOCK_E_TIMEOUT) {
            code = CMP_E_TIMEOUT;
            snprintf(msg, sizeof(msg), "timed out connecting to %s", what);
        } else {
            code = CMP_E_UNAVAILABLE;
            snprintf(msg, sizeof(msg), "cannot connect to %s (client not running?)",
                     what);
        }
        break;
    case CTL_RPC_E_TIMEOUT:
        code = CMP_E_TIMEOUT;
        snprintf(msg, sizeof(msg), "timed out waiting for the client");
        break;
    case CTL_RPC_E_PROTOCOL:
        code = CMP_E_PROTOCOL_INCOMPATIBLE;
        snprintf(msg, sizeof(msg), "invalid reply from the client");
        break;
    default:
        code = CMP_E_UNAVAILABLE;
        snprintf(msg, sizeof(msg), "connection to the client failed");
        break;
    }
    ctl_emit_error(o, code, msg, NULL);
    return ctl_exit_code_for(st, se, 0);
}

/* One step's timeout: --timeout or normal_ms, capped by the time left before
 * o->deadline_ms (at least 1 ms, so a passed deadline still ends in a timeout). */
static int
step_ms(const ctl_opts_t *o, int normal_ms)
{
    int ms = o->timeout_ms_override ? o->timeout_ms_override : normal_ms;
    if (!o->deadline_ms) return ms;
    long long left = o->deadline_ms - ctl_sock_now_ms();
    return left < 1 ? 1 : left < ms ? (int)left : ms;
}

int
ctl_session_open(const ctl_opts_t *o, ctl_sock_t *s, ctl_reply_t *hello)
{
    ctl_sock_err_t se = CTL_SOCK_OK;
    memset(hello, 0, sizeof(*hello));

    int st = ctl_rpc_connect(s, o->endpoint, step_ms(o, CTL_TIMEOUT_CONNECT_MS), &se);
    if (st != 0) return fail(o, (ctl_rpc_status_t)st, se, hello, o->endpoint);

    st = ctl_rpc_hello(s, step_ms(o, CTL_TIMEOUT_HELLO_MS), hello, &se);
    int rc;
    if (st != CTL_RPC_OK) {
        rc = fail(o, (ctl_rpc_status_t)st, se, hello, o->endpoint);
        goto err;
    }

    yyjson_val *r = hello->result;
    yyjson_val *caps = yyjson_obj_get(r, "capabilities");
    yyjson_val *c;
    size_t i, n;
    int shape = yyjson_is_str(yyjson_obj_get(r, "endpoint_name")) &&
                yyjson_is_str(yyjson_obj_get(r, "endpoint_version")) &&
                yyjson_is_str(yyjson_obj_get(r, "cmp_version")) &&
                yyjson_equals_str(yyjson_obj_get(r, "cmp_version"), CMP_VERSION) &&
                yyjson_is_str(yyjson_obj_get(r, "role")) && yyjson_is_arr(caps);
    if (shape) yyjson_arr_foreach(caps, i, n, c) shape = shape && yyjson_is_str(c);
    if (shape) return 0;
    rc = fail(o, CTL_RPC_E_PROTOCOL, 0, hello, o->endpoint);
err:
    ctl_reply_free(hello);
    ctl_sock_close(s);
    return rc;
}

int
ctl_session_call(const ctl_opts_t *o, ctl_sock_t *s, const char *method,
                 yyjson_mut_doc *pdoc, yyjson_mut_val *params, ctl_reply_t *reply)
{
    ctl_sock_err_t se = CTL_SOCK_OK;
    int st = ctl_rpc_call(s, 2, method, pdoc, params, step_ms(o, CTL_TIMEOUT_DEFAULT_MS),
                          reply, &se);
    if (st == CTL_RPC_OK) return 0;
    int rc = fail(o, (ctl_rpc_status_t)st, se, reply, o->endpoint);
    ctl_reply_free(reply);
    return rc;
}

/* The time left before deadline_ms, capped at cap_ms; 0 = passed. */
static int
until_deadline(long long deadline_ms, int cap_ms)
{
    if (!deadline_ms) return cap_ms;
    long long left = deadline_ms - ctl_sock_now_ms();
    return left <= 0 ? 0 : left < cap_ms ? (int)left : cap_ms;
}

int
ctl_status_poll(const ctl_opts_t *o, ctl_sock_t *s, int interval_ms,
                long long deadline_ms, int (*cb)(yyjson_val *status_result, void *arg),
                void *arg)
{
    for (;;) {
        /* With a deadline, a call may take all the time left: the client answers the
         * first status.get after session.connect only once the session start (name
         * resolution included) has run. */
        int call_ms = deadline_ms ? until_deadline(deadline_ms, INT_MAX)
                                  : step_ms(o, CTL_TIMEOUT_DEFAULT_MS);
        if (!call_ms) break;
        ctl_reply_t r;
        ctl_sock_err_t se = CTL_SOCK_OK;
        int st = ctl_rpc_call(s, 2, "status.get", NULL, NULL, call_ms, &r, &se);
        if (st != CTL_RPC_OK) {
            int rc = fail(o, (ctl_rpc_status_t)st, se, &r, o->endpoint);
            ctl_reply_free(&r);
            return rc;
        }
        int rc = cb(r.result, arg);
        ctl_reply_free(&r);
        if (rc != 0) return rc;

        int wait_ms = until_deadline(deadline_ms, interval_ms);
        if (!wait_ms) break;
        /* nothing is requested meanwhile, so a line arriving now is a protocol error */
        const char *line;
        size_t len;
        int e = ctl_sock_recv_line(s, CMP_MAX_RESPONSE_LINE, wait_ms, &line, &len);
        if (e == CTL_SOCK_E_TIMEOUT) continue;
        if (e == CTL_SOCK_OK) {
            ctl_emit_error(o, CMP_E_PROTOCOL_INCOMPATIBLE, "unexpected message", NULL);
            return 9;
        }
        ctl_emit_error(o, CMP_E_UNAVAILABLE,
                       e == CTL_SOCK_E_EOF ? "endpoint closed the connection"
                                           : "connection to the client failed",
                       NULL);
        return 1;
    }
    /* the same error as a call that runs out of time */
    return fail(o, CTL_RPC_E_TIMEOUT, CTL_SOCK_E_TIMEOUT, NULL, o->endpoint);
}

ctl_wait_verdict_t
ctl_session_wait_verdict(yyjson_val *status_result)
{
    yyjson_val *sess = yyjson_obj_get(status_result, "session");
    yyjson_val *state = yyjson_obj_get(sess, "state");
    yyjson_val *le = yyjson_obj_get(sess, "last_error");
    if (yyjson_equals_str(state, "connected")) return CTL_WAIT_CONNECTED;
    if (yyjson_is_obj(le))
        return yyjson_equals_str(state, "reconnecting") ? CTL_WAIT_FAILED_RETRYING
                                                        : CTL_WAIT_FAILED;
    if (yyjson_equals_str(state, "closed")) return CTL_WAIT_CANCELLED;
    return CTL_WAIT_PENDING;
}

int
ctl_oneshot(const ctl_opts_t *o, const char *method, yyjson_mut_doc *pdoc,
            yyjson_mut_val *params, ctl_reply_t *reply)
{
    ctl_sock_t s;
    ctl_reply_t hello;
    int rc = ctl_session_open(o, &s, &hello);
    if (rc != 0) return rc;
    ctl_reply_free(&hello);
    rc = ctl_session_call(o, &s, method, pdoc, params, reply);
    ctl_sock_close(&s);
    return rc;
}

int
ctl_print_result_json(yyjson_val *result)
{
    char *out = yyjson_val_write_opts(result, 0, NULL, NULL, NULL);
    if (!out) return 1;
    printf("%s\n", out);
    free(out);
    return 0;
}

static int
is_num_arr(yyjson_val *v)
{
    size_t idx, max;
    yyjson_val *e;
    if (yyjson_arr_size(v) == 0) return 0;
    yyjson_arr_foreach(v, idx, max, e)
    {
        if (!yyjson_is_num(e)) return 0;
    }
    return 1;
}

/* Scalars as text, a non-empty array of numbers as its values joined by ",";
 * null, absent, other arrays and objects as "-". */
static void
print_scalar(yyjson_val *v)
{
    if (is_num_arr(v)) {
        size_t idx, max;
        yyjson_val *e;
        yyjson_arr_foreach(v, idx, max, e)
        {
            if (idx) fputc(',', stdout);
            print_scalar(e);
        }
    } else if (yyjson_is_str(v)) {
        fputs(yyjson_get_str(v), stdout);
    } else if (yyjson_is_bool(v)) {
        fputs(yyjson_get_bool(v) ? "true" : "false", stdout);
    } else if (yyjson_is_uint(v)) {
        printf("%" PRIu64, yyjson_get_uint(v));
    } else if (yyjson_is_sint(v)) {
        printf("%" PRId64, yyjson_get_sint(v));
    } else if (yyjson_is_real(v)) {
        printf("%.2f", yyjson_get_real(v));
    } else {
        fputc('-', stdout);
    }
}

void
ctl_print_kv(yyjson_val *obj, const char *prefix)
{
    size_t idx, max;
    yyjson_val *k, *v;
    yyjson_obj_foreach(obj, idx, max, k, v)
    {
        char name[160];
        snprintf(name, sizeof(name), "%s%s", prefix, yyjson_get_str(k));
        if (yyjson_is_obj(v)) {
            size_t n = strlen(name);
            if (n + 2 < sizeof(name)) {
                name[n] = '.';
                name[n + 1] = '\0';
            }
            ctl_print_kv(v, name);
        } else {
            printf("%s: ", name);
            print_scalar(v);
            fputc('\n', stdout);
        }
    }
}
