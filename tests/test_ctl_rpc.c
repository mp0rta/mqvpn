// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* mqvpnctl RPC client against a scripted peer on a socketpair (POSIX only). */

#include "cmp_error.h"
#include "ctl_cmd.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#  define MSG_NOSIGNAL 0 /* macOS: the test ignores SIGPIPE instead */
#endif

#define CHECK(c)                                                                  \
    do {                                                                          \
        if (!(c)) {                                                               \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #c); \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

typedef struct {
    ctl_sock_t s;
    int peer;
} pair_t;

static void
pair_open(pair_t *p)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    memset(p, 0, sizeof(*p));
    p->s.fd = sv[0];
    p->peer = sv[1];
}

static void
pair_close(pair_t *p)
{
    ctl_sock_close(&p->s);
    if (p->peer >= 0) close(p->peer);
}

static void
peer_write(pair_t *p, const char *str)
{
    size_t n = strlen(str);
    CHECK(write(p->peer, str, n) == (ssize_t)n);
}

/* Read one request line the client sent and parse it. */
static yyjson_doc *
peer_read_request(pair_t *p)
{
    static char buf[4096];
    size_t n = 0;
    while (n < sizeof(buf)) {
        CHECK(read(p->peer, buf + n, 1) == 1);
        if (buf[n++] == '\n') break;
    }
    CHECK(buf[n - 1] == '\n');
    yyjson_doc *d = yyjson_read(buf, n - 1, 0);
    CHECK(d != NULL);
    return d;
}

static int
call_ping(pair_t *p, int timeout_ms, ctl_reply_t *r, ctl_sock_err_t *se)
{
    yyjson_mut_doc *d = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *params = yyjson_mut_obj(d);
    CHECK(d && params);
    int st = ctl_rpc_call(&p->s, 1, "system.ping", d, params, timeout_ms, r, se);
    yyjson_mut_doc_free(d);
    return st;
}

static void
rpc_call_ok(void)
{
    pair_t p;
    pair_open(&p);
    peer_write(&p, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"x\":1}}\n");
    ctl_reply_t r;
    ctl_sock_err_t se = CTL_SOCK_OK;
    CHECK(call_ping(&p, 1000, &r, &se) == CTL_RPC_OK);
    int x = 0;
    CHECK(json_get_int(yyjson_obj_get(r.result, "x"), &x) == 0 && x == 1);
    ctl_reply_free(&r);

    yyjson_doc *req = peer_read_request(&p);
    yyjson_val *root = yyjson_doc_get_root(req);
    CHECK(strcmp(yyjson_get_str(yyjson_obj_get(root, "jsonrpc")), "2.0") == 0);
    CHECK(yyjson_get_sint(yyjson_obj_get(root, "id")) == 1);
    CHECK(strcmp(yyjson_get_str(yyjson_obj_get(root, "method")), "system.ping") == 0);
    CHECK(yyjson_is_obj(yyjson_obj_get(root, "params")));
    yyjson_doc_free(req);
    pair_close(&p);
}

static void
rpc_no_params_member_when_null(void)
{
    pair_t p;
    pair_open(&p);
    peer_write(&p, "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n");
    ctl_reply_t r;
    ctl_sock_err_t se = CTL_SOCK_OK;
    CHECK(ctl_rpc_call(&p.s, 7, "system.version", NULL, NULL, 1000, &r, &se) ==
          CTL_RPC_OK);
    ctl_reply_free(&r);
    yyjson_doc *req = peer_read_request(&p);
    CHECK(yyjson_obj_get(yyjson_doc_get_root(req), "params") == NULL);
    yyjson_doc_free(req);
    pair_close(&p);
}

static void
rpc_call_remote_error(void)
{
    pair_t p;
    pair_open(&p);
    peer_write(
        &p, "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32003,\"message\":\"m\","
            "\"data\":{\"name\":\"MQVPN_CLIENT_PERMISSION_DENIED\"}}}\n");
    ctl_reply_t r;
    ctl_sock_err_t se = CTL_SOCK_OK;
    CHECK(call_ping(&p, 1000, &r, &se) == CTL_RPC_E_REMOTE);
    CHECK(r.error != NULL && r.error_code == -32003);
    CHECK(ctl_exit_code_for(CTL_RPC_E_REMOTE, 0, -32003) == 4);
    ctl_reply_free(&r);
    pair_close(&p);
}

static void
expect_protocol(const char *reply_line)
{
    pair_t p;
    pair_open(&p);
    peer_write(&p, reply_line);
    ctl_reply_t r;
    ctl_sock_err_t se = CTL_SOCK_OK;
    CHECK(call_ping(&p, 1000, &r, &se) == CTL_RPC_E_PROTOCOL);
    ctl_reply_free(&r); /* the command code frees the reply on every status */
    pair_close(&p);
}

static void
rpc_call_id_mismatch_is_protocol(void)
{
    expect_protocol("{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n");
    expect_protocol("{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"result\":{}}\n");
}

static void
rpc_call_malformed_is_protocol(void)
{
    expect_protocol("not json\n");
    expect_protocol("{\"jsonrpc\":\"2.0\",\"id\":1}\n");
    expect_protocol(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":1,\"error\":{\"code\":1}}\n");
    expect_protocol("{\"jsonrpc\":\"1.0\",\"id\":1,\"result\":1}\n");
    expect_protocol("{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":\"x\"}}\n");
}

static void
rpc_null_id_error_is_remote(void)
{
    pair_t p;
    pair_open(&p);
    peer_write(&p, "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32004,"
                   "\"message\":\"busy\",\"data\":{\"name\":\"MQVPN_CLIENT_BUSY\"}}}\n");
    ctl_reply_t r;
    ctl_sock_err_t se = CTL_SOCK_OK;
    CHECK(call_ping(&p, 1000, &r, &se) == CTL_RPC_E_REMOTE);
    CHECK(r.error_code == -32004);
    CHECK(ctl_exit_code_for(CTL_RPC_E_REMOTE, 0, -32004) == 1);
    ctl_reply_free(&r);
    pair_close(&p);
    /* a null id on a result reply stays a protocol error */
    expect_protocol("{\"jsonrpc\":\"2.0\",\"id\":null,\"result\":{}}\n");
}

static void
rpc_recv_line_keeps_trailing_bytes(void)
{
    pair_t p;
    pair_open(&p);
    peer_write(&p, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n{\"junk\":1}\r\n");
    ctl_reply_t r;
    ctl_sock_err_t se = CTL_SOCK_OK;
    CHECK(call_ping(&p, 1000, &r, &se) == CTL_RPC_OK);
    ctl_reply_free(&r);
    CHECK(p.s.rlen > 0);
    const char *line;
    size_t n;
    CHECK(ctl_sock_recv_line(&p.s, 4096, 1000, &line, &n) == CTL_SOCK_OK);
    CHECK(n == 10 && memcmp(line, "{\"junk\":1}", 10) == 0 && line[n] == '\0');
    pair_close(&p);
}

/* Writes "<head>" + len filler bytes + "<tail>" from a child so the peer never
 * blocks on a full socket buffer. */
static pid_t
spawn_big_writer(pair_t *p, size_t len)
{
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close((int)p->s.fd); /* else the parent's close never reaches EPIPE here */
        const char *head = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"";
        const char *tail = "\"}\n";
        char *chunk = malloc(8192);
        if (!chunk) _exit(1);
        memset(chunk, 'a', 8192);
        int fl = MSG_NOSIGNAL;
        if (send(p->peer, head, strlen(head), fl) < 0) _exit(0);
        for (size_t left = len; left > 0;) {
            size_t c = left < 8192 ? left : 8192;
            ssize_t w = send(p->peer, chunk, c, fl);
            if (w < 0) _exit(0); /* reader gave up (too long) */
            left -= (size_t)w;
        }
        (void)!send(p->peer, tail, strlen(tail), fl);
        _exit(0);
    }
    return pid;
}

static void
rpc_recv_line_grows_heap(void)
{
    pair_t p;
    pair_open(&p);
    pid_t pid = spawn_big_writer(&p, 100 * 1024);
    ctl_reply_t r;
    ctl_sock_err_t se = CTL_SOCK_OK;
    CHECK(call_ping(&p, 5000, &r, &se) == CTL_RPC_OK);
    CHECK(strlen(yyjson_get_str(r.result)) == 100 * 1024);
    ctl_reply_free(&r);
    CHECK(p.s.rcap >= 100 * 1024);
    size_t k = p.s.rcap / 4096;
    CHECK(p.s.rcap % 4096 == 0 && (k & (k - 1)) == 0);
    pair_close(&p);
    waitpid(pid, NULL, 0);

    pair_open(&p);
    pid = spawn_big_writer(&p, 300 * 1024);
    int st = call_ping(&p, 5000, &r, &se);
    CHECK(st == CTL_RPC_E_SOCK && se == CTL_SOCK_E_TOO_LONG);
    CHECK(ctl_exit_code_for(CTL_RPC_E_SOCK, CTL_SOCK_E_TOO_LONG, 0) == 1);
    CHECK(p.s.rcap <= 256 * 1024 + 1);
    pair_close(&p);
    waitpid(pid, NULL, 0);

    /* max_line counts the LF: max_line - 1 payload bytes pass, max_line do not */
    enum { MAXL = 5000 };
    static char buf[MAXL + 2];
    const char *line;
    size_t n;
    for (int over = 0; over < 2; over++) {
        pair_open(&p);
        memset(buf, 'a', MAXL - 1 + over);
        buf[MAXL - 1 + over] = '\n';
        buf[MAXL + over] = '\0';
        peer_write(&p, buf);
        int e = ctl_sock_recv_line(&p.s, MAXL, 1000, &line, &n);
        CHECK(over ? e == CTL_SOCK_E_TOO_LONG : (e == CTL_SOCK_OK && n == MAXL - 1));
        CHECK(p.s.rcap <= MAXL + 1);
        pair_close(&p);
    }
    /* no LF at all: stops at max_line instead of growing past it */
    pair_open(&p);
    memset(buf, 'a', MAXL);
    buf[MAXL] = '\0';
    peer_write(&p, buf);
    CHECK(ctl_sock_recv_line(&p.s, MAXL, 1000, &line, &n) == CTL_SOCK_E_TOO_LONG);
    CHECK(p.s.rcap <= MAXL + 1);
    pair_close(&p);
}

static void
rpc_timeout(void)
{
    pair_t p;
    pair_open(&p);
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    ctl_reply_t r;
    ctl_sock_err_t se = CTL_SOCK_OK;
    CHECK(call_ping(&p, 100, &r, &se) == CTL_RPC_E_TIMEOUT);
    clock_gettime(CLOCK_MONOTONIC, &b);
    long ms = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
    CHECK(ms >= 99 && ms <= 1500); /* ms floors twice; sanitizer runners are slow */
    CHECK(ctl_exit_code_for(CTL_RPC_E_TIMEOUT, se, 0) == 8);
    pair_close(&p);
}

static void
rpc_eof(void)
{
    pair_t p;
    pair_open(&p);
    close(p.peer);
    p.peer = -1;
    ctl_reply_t r;
    ctl_sock_err_t se = CTL_SOCK_OK;
    int st = call_ping(&p, 1000, &r, &se);
    CHECK(st == CTL_RPC_E_SOCK);
    CHECK(se == CTL_SOCK_E_EOF || se == CTL_SOCK_E_IO); /* send may fail first (EPIPE) */
    CHECK(ctl_exit_code_for((ctl_rpc_status_t)st, se, 0) == 1);
    pair_close(&p);

    /* peer closes with nothing sent: plain EOF on read */
    pair_open(&p);
    close(p.peer);
    p.peer = -1;
    const char *line;
    size_t n;
    CHECK(ctl_sock_recv_line(&p.s, 4096, 1000, &line, &n) == CTL_SOCK_E_EOF);
    pair_close(&p);
}

static void
rpc_hello_params_shape(void)
{
    pair_t p;
    pair_open(&p);
    peer_write(&p, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n");
    ctl_reply_t r;
    ctl_sock_err_t se = CTL_SOCK_OK;
    CHECK(ctl_rpc_hello(&p.s, 1000, &r, &se) == CTL_RPC_OK);
    ctl_reply_free(&r);
    yyjson_doc *req = peer_read_request(&p);
    yyjson_val *root = yyjson_doc_get_root(req);
    CHECK(strcmp(yyjson_get_str(yyjson_obj_get(root, "method")), "system.hello") == 0);
    yyjson_val *pr = yyjson_obj_get(root, "params");
    CHECK(strcmp(yyjson_get_str(yyjson_obj_get(pr, "client_name")), "mqvpnctl") == 0);
    yyjson_val *v = yyjson_obj_get(pr, "cmp_versions");
    CHECK(yyjson_arr_size(v) == 1 &&
          strcmp(yyjson_get_str(yyjson_arr_get_first(v)), "1.0") == 0);
    yyjson_doc_free(req);
    pair_close(&p);
}

static void
exit_code_table(void)
{
    CHECK(ctl_exit_code_for(CTL_RPC_OK, 0, 0) == 0);
    CHECK(ctl_exit_code_for(CTL_RPC_E_CONNECT, CTL_SOCK_E_NOENT, 0) == 5);
    CHECK(ctl_exit_code_for(CTL_RPC_E_CONNECT, CTL_SOCK_E_REFUSED, 0) == 5);
    CHECK(ctl_exit_code_for(CTL_RPC_E_CONNECT, CTL_SOCK_E_IO, 0) == 5);
    CHECK(ctl_exit_code_for(CTL_RPC_E_CONNECT, CTL_SOCK_E_ACCESS, 0) == 4);
    CHECK(ctl_exit_code_for(CTL_RPC_E_CONNECT, CTL_SOCK_E_TIMEOUT, 0) == 8);
    CHECK(ctl_exit_code_for(CTL_RPC_E_SOCK, CTL_SOCK_E_IO, 0) == 1);
    CHECK(ctl_exit_code_for(CTL_RPC_E_SOCK, CTL_SOCK_E_EOF, 0) == 1);
    CHECK(ctl_exit_code_for(CTL_RPC_E_TIMEOUT, CTL_SOCK_E_TIMEOUT, 0) == 8);
    CHECK(ctl_exit_code_for(CTL_RPC_E_REMOTE, 0, -32002) == 9);
    CHECK(ctl_exit_code_for(CTL_RPC_E_REMOTE, 0, 1009) == 6);
    CHECK(ctl_exit_code_for(CTL_RPC_E_REMOTE, 0, -32601) == 1);
    CHECK(ctl_exit_code_for(CTL_RPC_E_PROTOCOL, 0, 0) == 9);
}

static void
rpc_connect_enoent(void)
{
    ctl_sock_t s;
    ctl_sock_err_t se = CTL_SOCK_OK;
    CHECK(ctl_rpc_connect(&s, "/nonexistent-mqvpn-dir/client.sock", 1000, &se) ==
          CTL_RPC_E_CONNECT);
    CHECK(se == CTL_SOCK_E_NOENT);
}

static void
read_notification_ok(void)
{
    pair_t p;
    pair_open(&p);
    peer_write(&p, "{\"jsonrpc\":\"2.0\",\"method\":\"events.notify\","
                   "\"params\":{\"stream_id\":3}}\n");
    yyjson_doc *doc = NULL;
    const char *method = NULL;
    yyjson_val *params = NULL;
    ctl_sock_err_t se = CTL_SOCK_OK;
    CHECK(ctl_rpc_read_notification(&p.s, 1000, &doc, &method, &params, &se) ==
          CTL_RPC_OK);
    CHECK(strcmp(method, "events.notify") == 0);
    CHECK(yyjson_get_sint(yyjson_obj_get(params, "stream_id")) == 3);
    yyjson_doc_free(doc);
    pair_close(&p);
}

static void
read_notification_rejects_reply(void)
{
    pair_t p;
    pair_open(&p);
    peer_write(&p, "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n");
    yyjson_doc *doc = NULL;
    const char *method = NULL;
    yyjson_val *params = NULL;
    ctl_sock_err_t se = CTL_SOCK_OK;
    CHECK(ctl_rpc_read_notification(&p.s, 1000, &doc, &method, &params, &se) ==
          CTL_RPC_E_PROTOCOL);
    pair_close(&p);
}

static void
read_notification_timeout(void)
{
    pair_t p;
    pair_open(&p);
    yyjson_doc *doc = NULL;
    const char *method = NULL;
    yyjson_val *params = NULL;
    ctl_sock_err_t se = CTL_SOCK_OK;
    CHECK(ctl_rpc_read_notification(&p.s, 50, &doc, &method, &params, &se) ==
          CTL_RPC_E_TIMEOUT);
    CHECK(se == CTL_SOCK_E_TIMEOUT);
    pair_close(&p);
}

static void
read_notification_eof(void)
{
    pair_t p;
    pair_open(&p);
    close(p.peer);
    p.peer = -1;
    yyjson_doc *doc = NULL;
    const char *method = NULL;
    yyjson_val *params = NULL;
    ctl_sock_err_t se = CTL_SOCK_OK;
    CHECK(ctl_rpc_read_notification(&p.s, 1000, &doc, &method, &params, &se) ==
          CTL_RPC_E_SOCK);
    CHECK(se == CTL_SOCK_E_EOF);
    pair_close(&p);
}

static void
rate_bps(void)
{
    uint64_t bps = 7;
    CHECK(ctl_rate_bps(0, 125000, 1000, &bps) == 1 && bps == 1000000);
    CHECK(ctl_rate_bps(1000, 1000, 500, &bps) == 1 && bps == 0);
    CHECK(ctl_rate_bps(10, 5, 1000, &bps) == 0);
    CHECK(ctl_rate_bps(0, 1, 0, &bps) == 0);
    CHECK(ctl_rate_bps(0, 1, -5, &bps) == 0);
    /* a 64-bit delta does not overflow the intermediate product */
    CHECK(ctl_rate_bps(0, 1ULL << 60, 1000, &bps) == 1 && bps == 1ULL << 63);
    CHECK(ctl_rate_bps(0, UINT64_MAX, 1000, &bps) == 1 && bps == UINT64_MAX);
}

/* Child that answers the first `answers` status.get requests (-1 = all) with a
 * connecting session, each delay_ms after it arrives, then reads without answering
 * until EOF. */
static pid_t
spawn_status_peer(pair_t *p, int answers, int delay_ms)
{
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close((int)p->s.fd);
        const char *reply = "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"session\":"
                            "{\"state\":\"connecting\",\"last_error\":null}}}\n";
        char c;
        for (int n = 0;;) {
            ssize_t r = read(p->peer, &c, 1);
            if (r <= 0) _exit(0);
            if (c != '\n') continue;
            if (answers >= 0 && n++ >= answers) continue;
            struct timespec d = {delay_ms / 1000, (delay_ms % 1000) * 1000000L};
            nanosleep(&d, NULL);
            (void)!send(p->peer, reply, strlen(reply), MSG_NOSIGNAL);
        }
    }
    close(p->peer);
    p->peer = -1;
    return pid;
}

static int
count_rounds(yyjson_val *result, void *arg)
{
    (void)result;
    ++*(int *)arg;
    return 0;
}

/* stderr goes to a temporary file between the two calls; stderr_end returns what
 * was written (static buffer). */
static int saved_stderr = -1;
static FILE *stderr_file;

static void
stderr_begin(void)
{
    fflush(stderr);
    CHECK((stderr_file = tmpfile()) != NULL);
    CHECK((saved_stderr = dup(STDERR_FILENO)) >= 0);
    CHECK(dup2(fileno(stderr_file), STDERR_FILENO) >= 0);
}

static const char *
stderr_end(void)
{
    static char buf[1024];
    fflush(stderr);
    CHECK(dup2(saved_stderr, STDERR_FILENO) >= 0);
    close(saved_stderr);
    rewind(stderr_file);
    size_t n = fread(buf, 1, sizeof(buf) - 1, stderr_file);
    buf[n] = '\0';
    fclose(stderr_file);
    return buf;
}

#define TIMED_OUT "mqvpnctl: timed out waiting for the client\n"

static void
poll_deadline(void)
{
    ctl_opts_t o = {.endpoint = "test"};
    for (int silent = 0; silent < 2; silent++) {
        pair_t p;
        pair_open(&p);
        /* polls at ~0, 300, 600, 900 ms; the silent peer leaves the last unanswered */
        pid_t pid = spawn_status_peer(&p, silent ? 3 : -1, 0);
        int rounds = 0;
        long long start = ctl_sock_now_ms();
        stderr_begin();
        int rc = ctl_status_poll(&o, &p.s, 300, start + 1000, count_rounds, &rounds);
        const char *err = stderr_end();
        long long ms = ctl_sock_now_ms() - start;
        CHECK(rc == 8);
        CHECK(strcmp(err, TIMED_OUT) == 0);
        CHECK(ms >= 990 && ms < 2000);
        CHECK(silent ? rounds == 3 : rounds >= 3);
        pair_close(&p);
        waitpid(pid, NULL, 0);
    }
}

static int
stop_round(yyjson_val *result, void *arg)
{
    (void)result;
    ++*(int *)arg;
    return 7;
}

/* Without --timeout, a status.get answered after the default step but before the
 * deadline is not a timeout (connect's first one waits for the session start). */
static void
poll_slow_answer(void)
{
    ctl_opts_t o = {.endpoint = "test"};
    pair_t p;
    pair_open(&p);
    pid_t pid = spawn_status_peer(&p, -1, CTL_TIMEOUT_DEFAULT_MS + 500);
    int rounds = 0;
    long long start = ctl_sock_now_ms();
    o.deadline_ms = start + CTL_TIMEOUT_DEFAULT_MS + 3000;
    int rc = ctl_status_poll(&o, &p.s, 300, o.deadline_ms, stop_round, &rounds);
    long long ms = ctl_sock_now_ms() - start;
    CHECK(rc == 7 && rounds == 1);
    CHECK(ms >= CTL_TIMEOUT_DEFAULT_MS + 490);
    pair_close(&p);
    waitpid(pid, NULL, 0);
}

/* o.deadline_ms caps a call that would otherwise wait the full default timeout. */
static void
call_deadline(void)
{
    pair_t p;
    pair_open(&p);
    ctl_opts_t o = {.endpoint = "test"};
    long long start = ctl_sock_now_ms();
    o.deadline_ms = start + 300;
    ctl_reply_t r;
    stderr_begin();
    int rc = ctl_session_call(&o, &p.s, "session.connect", NULL, NULL, &r);
    const char *err = stderr_end();
    long long ms = ctl_sock_now_ms() - start;
    CHECK(rc == 8);
    CHECK(strcmp(err, TIMED_OUT) == 0);
    CHECK(ms >= 290 && ms < 1500);
    pair_close(&p);
}

static ctl_wait_verdict_t
verdict_of(const char *json)
{
    yyjson_doc *d = yyjson_read(json, strlen(json), 0);
    CHECK(d != NULL);
    ctl_wait_verdict_t v = ctl_session_wait_verdict(yyjson_doc_get_root(d));
    yyjson_doc_free(d);
    return v;
}

#define LE "{\"code\":1004,\"message\":\"server unreachable\"}"

static void
wait_verdict(void)
{
    CHECK(verdict_of("{\"session\":{\"state\":\"connected\",\"last_error\":null}}") ==
          CTL_WAIT_CONNECTED);
    /* connected wins over a stale last_error */
    CHECK(verdict_of("{\"session\":{\"state\":\"connected\",\"last_error\":" LE "}}") ==
          CTL_WAIT_CONNECTED);
    CHECK(verdict_of("{\"session\":{\"state\":\"reconnecting\",\"last_error\":" LE
                     "}}") == CTL_WAIT_FAILED_RETRYING);
    CHECK(verdict_of("{\"session\":{\"state\":\"closed\",\"last_error\":" LE "}}") ==
          CTL_WAIT_FAILED);
    CHECK(verdict_of("{\"session\":{\"state\":\"authenticating\",\"last_error\":" LE
                     "}}") == CTL_WAIT_FAILED);
    CHECK(verdict_of("{\"session\":{\"state\":\"closed\",\"last_error\":null}}") ==
          CTL_WAIT_CANCELLED);
    CHECK(verdict_of("{\"session\":{\"state\":\"connecting\",\"last_error\":null}}") ==
          CTL_WAIT_PENDING);
    CHECK(verdict_of("{\"session\":{\"state\":\"reconnecting\",\"last_error\":null}}") ==
          CTL_WAIT_PENDING);
    CHECK(verdict_of("{}") == CTL_WAIT_PENDING);
}

int
main(void)
{
    signal(SIGPIPE, SIG_IGN);
    rpc_call_ok();
    rpc_no_params_member_when_null();
    rpc_call_remote_error();
    rpc_call_id_mismatch_is_protocol();
    rpc_call_malformed_is_protocol();
    rpc_null_id_error_is_remote();
    rpc_recv_line_keeps_trailing_bytes();
    rpc_recv_line_grows_heap();
    rpc_timeout();
    rpc_eof();
    rpc_hello_params_shape();
    exit_code_table();
    rate_bps();
    rpc_connect_enoent();
    read_notification_ok();
    read_notification_rejects_reply();
    read_notification_timeout();
    read_notification_eof();
    poll_deadline();
    poll_slow_answer();
    call_deadline();
    wait_verdict();
    printf("test_ctl_rpc: all passed\n");
    return 0;
}
