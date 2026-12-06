// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mgmt_win_charset.c — adapter names between the ANSI code page and UTF-8.
 * Depends on nothing but Win32, so tests link it alone.
 */

#ifdef _WIN32

#  include "mgmt_win_charset.h"

#  include <limits.h>
#  include <windows.h>

/* Wide characters of the longest adapter name (IFNAMSIZ in
 * platform_internal_win.h). */
#  define NAME_WCHARS 256

/* Adapter names come from the configuration, command line or file, and are only
 * passed to Wintun. */
void
mgmt_win_acp_to_utf8(const char *src, char *dst, size_t dstlen)
{
    WCHAR w[NAME_WCHARS];
    dst[0] = '\0';
    if (!src[0]) return;
    if (MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, src, -1, w, NAME_WCHARS) == 0)
        return;
    if (WideCharToMultiByte(CP_UTF8, 0, w, -1, dst, (int)dstlen, NULL, NULL) == 0)
        dst[0] = '\0';
}

int
mgmt_win_utf8_to_acp(const char *in, char *out, size_t out_len)
{
    WCHAR w[NAME_WCHARS];
    /* cbMultiByte 0 would ask for the size instead of converting */
    if (out_len == 0 || out_len > INT_MAX) return -1;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, in, -1, w, NAME_WCHARS) == 0)
        return -1;
    /* With a UTF-8 code page every character exists, and the flags and the
     * default-char report must be 0 and NULL. */
    int utf8 = GetACP() == CP_UTF8;
    BOOL lossy = FALSE;
    if (WideCharToMultiByte(CP_ACP, utf8 ? 0 : WC_NO_BEST_FIT_CHARS, w, -1, out,
                            (int)out_len, NULL, utf8 ? NULL : &lossy) == 0 ||
        lossy) {
        out[0] = '\0';
        return -1;
    }
    return 0;
}

#endif /* _WIN32 */
