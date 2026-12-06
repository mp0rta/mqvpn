// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mgmt_win_charset.h — adapter names between the ANSI code page (what the
 * configuration and Wintun use) and UTF-8 (what the management IPC carries).
 */
#ifndef MQVPN_MGMT_WIN_CHARSET_H
#define MQVPN_MGMT_WIN_CHARSET_H

#include <stddef.h>

/* An ANSI-code-page string as UTF-8 in dst; "" when invalid or it does not fit. */
void mgmt_win_acp_to_utf8(const char *src, char *dst, size_t dstlen);

/* A UTF-8 string in the ANSI code page. 0 = ok; -1 = invalid UTF-8, a
 * character the code page lacks, or out too small. */
int mgmt_win_utf8_to_acp(const char *in, char *out, size_t out_len);

#endif /* MQVPN_MGMT_WIN_CHARSET_H */
