// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mgmt_win_charset.h — names and paths between UTF-8 (what the engine keeps),
 * the ANSI code page (argv, fopen) and UTF-16 (what Windows APIs take).
 */
#ifndef MQVPN_MGMT_WIN_CHARSET_H
#define MQVPN_MGMT_WIN_CHARSET_H

#include <stddef.h>

/* The longest name the code page converters take, in wide characters
 * including the NUL: a Windows adapter name (IF_MAX_STRING_SIZE + 1). */
#define MGMT_WIN_NAME_MAX 257

/* An ANSI-code-page string as UTF-8 in dst; "" when invalid or it does not fit. */
void mgmt_win_acp_to_utf8(const char *src, char *dst, size_t dstlen);

/* A UTF-8 string in the ANSI code page. 0 = ok; -1 = invalid UTF-8, a
 * character the code page lacks, longer than MGMT_WIN_NAME_MAX - 1 characters,
 * or out too small. */
int mgmt_win_utf8_to_acp(const char *in, char *out, size_t out_len);

/* out holds out_units wide characters including the NUL.
 * 0 on success; -1 when utf8 is not valid UTF-8 or does not fit. */
int mgmt_win_utf8_to_wide(const char *utf8, wchar_t *out, size_t out_units);

#endif /* MQVPN_MGMT_WIN_CHARSET_H */
