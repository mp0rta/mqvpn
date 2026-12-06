// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef CTL_CMD_H
#define CTL_CMD_H

#include "ctl_rpc.h"

#include "cmp_endpoint.h"

typedef struct {
    const char *endpoint;
    int timeout_ms_override; /* 0 = per-stage defaults */
    int json;
    long long deadline_ms; /* ctl_sock_now_ms() time that caps every step; 0 = none */
} ctl_opts_t;

/* argv = the positional arguments after the command name. Return value = process
 * exit code. */
typedef struct {
    const char *name;
    int (*fn)(const ctl_opts_t *o, int argc, char **argv);
    const char *help; /* one line in the usage text */
} ctl_command_t;

int ctl_cmd_version(const ctl_opts_t *o, int argc, char **argv);
int ctl_cmd_status(const ctl_opts_t *o, int argc, char **argv);
int ctl_cmd_paths(const ctl_opts_t *o, int argc, char **argv);
int ctl_cmd_stats(const ctl_opts_t *o, int argc, char **argv);
int ctl_cmd_events(const ctl_opts_t *o, int argc, char **argv);
int ctl_cmd_connect(const ctl_opts_t *o, int argc, char **argv);
int ctl_cmd_disconnect(const ctl_opts_t *o, int argc, char **argv);
int ctl_cmd_reconnect(const ctl_opts_t *o, int argc, char **argv);

#ifdef _WIN32
/* argv and getenv are in the ANSI code page; the endpoint code takes UTF-8.
 * 0 = ok, -1 = invalid input or out does not fit (out_len >= CTL_ACP_UTF8_MAX is
 * enough for any input that fits the conversion's wide buffer). */
#  define CTL_ACP_UTF8_MAX (CMP_ENDPOINT_MAX * 3)
int ctl_acp_to_utf8(const char *in, char *out, size_t out_len);
#endif

/* connect + hello + a check of the hello result's shape. 0 = ok (*s connected, *hello
 * released by the caller with ctl_reply_free). Non-zero = the exit code, the error is
 * already printed. */
int ctl_session_open(const ctl_opts_t *o, ctl_sock_t *s, ctl_reply_t *hello);
/* ctl_session_open and ctl_session_call wait at most until o->deadline_ms. */
/* One request. 0 = ok (reply released by the caller). Non-zero = the exit code, the
 * error is already printed. pdoc stays owned by the caller. */
int ctl_session_call(const ctl_opts_t *o, ctl_sock_t *s, const char *method,
                     yyjson_mut_doc *pdoc, yyjson_mut_val *params, ctl_reply_t *reply);
/* Calls status.get on one connection every interval_ms until cb returns
 * non-zero (that value is returned) or deadline_ms (ctl_sock_now_ms() time)
 * passes (returns 8, printed like any timeout, the time spent in calls
 * included). A call may wait until deadline_ms; with deadline_ms 0 (no
 * deadline) it waits --timeout or the default step. Other failures return their
 * exit code, the error already printed. */
int ctl_status_poll(const ctl_opts_t *o, ctl_sock_t *s, int interval_ms,
                    long long deadline_ms,
                    int (*cb)(yyjson_val *status_result, void *arg), void *arg);
typedef enum {
    CTL_WAIT_PENDING = 0,
    CTL_WAIT_CONNECTED,       /* exit 0 */
    CTL_WAIT_FAILED,          /* exit 6, print last_error */
    CTL_WAIT_FAILED_RETRYING, /* exit 6, print last_error and "the client keeps retrying"
                               */
    CTL_WAIT_CANCELLED        /* exit 6, "cancelled" */
} ctl_wait_verdict_t;
/* From one status.get result. */
ctl_wait_verdict_t ctl_session_wait_verdict(yyjson_val *status_result);
/* --json: the result on one line. 0, or 1 when it cannot be built. */
int ctl_print_result_json(yyjson_val *result);
/* "key: value" per scalar member (prefix + key), nested objects as "a.b"; null is "-". */
void ctl_print_kv(yyjson_val *obj, const char *prefix);
/* HANDLE IFACE STATE RTT RX TX, one row per element of a path array. */
void ctl_print_path_table(yyjson_val *paths);

/* open + one call + close, hello ignored. 0 = ok (reply released by the caller),
 * else the exit code. */
int ctl_oneshot(const ctl_opts_t *o, const char *method, yyjson_mut_doc *pdoc,
                yyjson_mut_val *params, ctl_reply_t *reply);

/* Failure output shared by every command. json: one {"error":{...}} line on
 * stdout, nothing on stderr. text: "mqvpnctl: <message>" on stderr. With
 * remote_error the endpoint's code, message and data are passed through. */
void ctl_emit_error(const ctl_opts_t *o, int code, const char *message,
                    yyjson_val *remote_error);

#endif /* CTL_CMD_H */
