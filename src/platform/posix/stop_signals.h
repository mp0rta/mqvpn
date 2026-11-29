// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * stop_signals.h — how a POSIX platform loop meets the signals that would
 * otherwise end the process before its cleanup runs. The cleanup matters:
 * a client that dies without it leaves its kill switch, routes and DNS
 * override applied.
 *
 * Shared by the Linux and macOS platform layers. Signal handling stays in
 * the CLI's platform layers; the library installs none.
 */
#ifndef MQVPN_STOP_SIGNALS_H
#define MQVPN_STOP_SIGNALS_H

#include <event2/event.h>
#include <signal.h>

enum { MQVPN_N_STOP_SIGNALS = 3 };

typedef struct {
    struct event *ev[MQVPN_N_STOP_SIGNALS];
} mqvpn_stop_signals_t;

/* 1 when the process was started with `sig` ignored, as nohup does. */
static inline int
mqvpn_signal_inherited_ignored(int sig)
{
    struct sigaction sa;
    return sigaction(sig, NULL, &sa) == 0 && sa.sa_handler == SIG_IGN;
}

/* Route the stop signals to `cb` on `eb`. SIGHUP is one of them because its
 * default action ends the process with no cleanup when the terminal or the
 * SSH session goes away; under nohup it stays ignored. To stop on another
 * signal, add it to the list. */
static inline void
mqvpn_stop_signals_add(mqvpn_stop_signals_t *ss, struct event_base *eb,
                       event_callback_fn cb, void *arg)
{
    static const int signals[MQVPN_N_STOP_SIGNALS] = {SIGINT, SIGTERM, SIGHUP};

    for (int i = 0; i < MQVPN_N_STOP_SIGNALS; i++) {
        if (signals[i] == SIGHUP && mqvpn_signal_inherited_ignored(SIGHUP)) continue;
        ss->ev[i] = evsignal_new(eb, signals[i], cb, arg);
        if (ss->ev[i]) event_add(ss->ev[i], NULL);
    }
}

static inline void
mqvpn_stop_signals_free(mqvpn_stop_signals_t *ss)
{
    for (int i = 0; i < MQVPN_N_STOP_SIGNALS; i++) {
        if (!ss->ev[i]) continue;
        event_del(ss->ev[i]);
        event_free(ss->ev[i]);
        ss->ev[i] = NULL;
    }
}

/* Ignore SIGPIPE for the whole process, before anything is set up. stdout
 * and stderr may be a pipe (`mqvpn ... | tee log`, a supervisor); once its
 * reader is gone, the next log line would kill the process with SIGPIPE
 * before any cleanup, and the shutdown path logs first. With the signal
 * ignored the write fails with EPIPE and cleanup completes. The helpers the
 * platform runs (ip, iptables, pfctl, ...) inherit the setting on purpose:
 * they write to the same dead pipe. */
static inline void
mqvpn_ignore_sigpipe(void)
{
    signal(SIGPIPE, SIG_IGN);
}

#endif /* MQVPN_STOP_SIGNALS_H */
