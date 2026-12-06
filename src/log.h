// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_LOG_H
#define MQVPN_LOG_H

#include <stdio.h>
#include <stdarg.h>

#include "libmqvpn.h" /* mqvpn_log_fn, mqvpn_log_level_t (sole definition) */

void mqvpn_log_set_level(mqvpn_log_level_t level);

/* Process-wide sink for every global log line: the bundled binds, the Android
 * reactor, addr_pool, the hybrid lwIP glue, auth's genkey errors and the CLI
 * platform code (config, the per-OS layers). Lines about one client
 * (the path state machine's included) or one server go through that object's
 * log callback instead. NULL restores the stderr writer, which is the
 * default. The sink receives the formatted message with no timestamp or
 * level prefix and no trailing newline (at most 1023 bytes; longer lines are
 * truncated), on the thread that logged, after the level filter; it must be
 * safe from any thread and must not log through mqvpn_log() itself. Set it
 * once, before any client exists. Hidden in libmqvpn.so like mqvpn_log
 * itself. Its users are the processes whose stderr goes nowhere or is not
 * wanted: the static-archive consumers (Android JNI -> logcat, iOS
 * extension -> os_log) and, on Linux, macOS and Windows, the CLI's log file
 * (--log-file, and a Windows service by default; log_file.c). */
void mqvpn_log_set_sink(mqvpn_log_fn fn, void *user_ctx);
/* Sets the sink like mqvpn_log_set_sink() and returns the previous callback
 * and context in *old_fn and *old_ctx (either may be NULL), so a caller can
 * capture lines for a while and put the previous sink back. Not synchronised
 * with loggers on other threads: a line logged on another thread meanwhile
 * may reach the new sink (with either context, even after the swap back), so
 * the sink must not depend on its context staying valid, and another
 * thread's ERROR line may become the captured text. */
void mqvpn_log_swap_sink(mqvpn_log_fn fn, void *user_ctx, mqvpn_log_fn *old_fn,
                         void **old_ctx);
/* Writes msg as mqvpn_log() does with no sink: timestamp, level and a
 * newline on stderr. No level filter. For a sink that passes lines on. */
void mqvpn_log_stderr(mqvpn_log_level_t level, const char *msg);
/* The same line on fp (a sink that writes a file). */
void mqvpn_log_fprint(FILE *fp, mqvpn_log_level_t level, const char *msg);
#ifdef _MSC_VER
void mqvpn_log(mqvpn_log_level_t level, const char *fmt, ...);
#else
void mqvpn_log(mqvpn_log_level_t level, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
#endif

#define LOG_DBG(fmt, ...) mqvpn_log(MQVPN_LOG_DEBUG, fmt, ##__VA_ARGS__)
#define LOG_INF(fmt, ...) mqvpn_log(MQVPN_LOG_INFO, fmt, ##__VA_ARGS__)
#define LOG_WRN(fmt, ...) mqvpn_log(MQVPN_LOG_WARN, fmt, ##__VA_ARGS__)
#define LOG_ERR(fmt, ...) mqvpn_log(MQVPN_LOG_ERROR, fmt, ##__VA_ARGS__)

#endif /* MQVPN_LOG_H */
