// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_mgmt_win_charset.c — names between UTF-8, the ANSI code page and
 * UTF-16 (src/platform/windows/mgmt_win_charset.c). Own checks, not assert().
 */
#include "mgmt_win_charset.h"

#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <ifdef.h> /* IF_MAX_STRING_SIZE */

/* 40 Japanese characters, 120 bytes: "イーサネット" six times, then "イーサネ" */
#define JA6  "\xe3\x82\xa4\xe3\x83\xbc\xe3\x82\xb5\xe3\x83\x8d\xe3\x83\x83\xe3\x83\x88"
#define JA40 JA6 JA6 JA6 JA6 JA6 JA6 "\xe3\x82\xa4\xe3\x83\xbc\xe3\x82\xb5\xe3\x83\x8d"

static int g_fail;

#define CHECK(cond)                                                         \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            g_fail++;                                                       \
        }                                                                   \
    } while (0)

int
main(void)
{
    char acp[64], utf8[64];

    /* ASCII goes both ways unchanged */
    CHECK(mgmt_win_utf8_to_acp("Ethernet 2", acp, sizeof(acp)) == 0);
    CHECK(strcmp(acp, "Ethernet 2") == 0);
    mgmt_win_acp_to_utf8(acp, utf8, sizeof(utf8));
    CHECK(strcmp(utf8, "Ethernet 2") == 0);

    /* invalid UTF-8 */
    CHECK(mgmt_win_utf8_to_acp("bad\xff", acp, sizeof(acp)) == -1);
    CHECK(mgmt_win_utf8_to_acp("\xe6\x97", acp, sizeof(acp)) == -1);

    /* U+1F600 is in no ANSI code page (only a UTF-8 one has it) */
    if (GetACP() != CP_UTF8)
        CHECK(mgmt_win_utf8_to_acp("eth\xf0\x9f\x98\x80", acp, sizeof(acp)) == -1);

    /* out too small, including room for the NUL */
    CHECK(mgmt_win_utf8_to_acp("Ethernet", acp, 4) == -1);
    CHECK(mgmt_win_utf8_to_acp("Ethernet", acp, 8) == -1);
    CHECK(mgmt_win_utf8_to_acp("Ethernet", acp, 9) == 0);
    CHECK(mgmt_win_utf8_to_acp("Ethernet", acp, 0) == -1);

    /* longer than the converter takes */
    char longname[MGMT_WIN_NAME_MAX + 1];
    memset(longname, 'a', MGMT_WIN_NAME_MAX);
    longname[MGMT_WIN_NAME_MAX] = '\0';
    CHECK(mgmt_win_utf8_to_acp(longname, acp, sizeof(acp)) == -1);

    /* a command-line name of 256 characters, the longest adapter name, gets through */
    char longutf8[IF_MAX_STRING_SIZE + 1];
    longname[IF_MAX_STRING_SIZE] = '\0';
    mgmt_win_acp_to_utf8(longname, longutf8, sizeof(longutf8));
    CHECK(strlen(longutf8) == IF_MAX_STRING_SIZE);

    /* UTF-8 to UTF-16, what a Windows API that takes a name is given */
    wchar_t w[IF_MAX_STRING_SIZE + 1];
    char back[3 * IF_MAX_STRING_SIZE + 1];

    /* a 40-character Japanese name converts and comes back unchanged */
    CHECK(mgmt_win_utf8_to_wide(JA40, w, IF_MAX_STRING_SIZE + 1) == 0);
    CHECK(wcslen(w) == 40);
    CHECK(w[0] == 0x30A4 && w[39] == 0x30CD); /* イ ... ネ */
    CHECK(WideCharToMultiByte(CP_UTF8, 0, w, -1, back, (int)sizeof(back), NULL, NULL) >
          0);
    CHECK(strcmp(back, JA40) == 0);

    /* the longest adapter name, 256 characters (768 bytes of UTF-8), fits
     * IF_MAX_STRING_SIZE + 1 units; 257 characters do not */
    char longest[3 * (IF_MAX_STRING_SIZE + 1) + 1];
    for (int i = 0; i < IF_MAX_STRING_SIZE + 1; i++)
        memcpy(longest + 3 * i, "\xe3\x82\xa4", 3);
    longest[3 * (IF_MAX_STRING_SIZE + 1)] = '\0';
    CHECK(mgmt_win_utf8_to_wide(longest, w, IF_MAX_STRING_SIZE + 1) == -1);
    longest[3 * IF_MAX_STRING_SIZE] = '\0';
    CHECK(mgmt_win_utf8_to_wide(longest, w, IF_MAX_STRING_SIZE + 1) == 0);
    CHECK(wcslen(w) == IF_MAX_STRING_SIZE);

    /* invalid UTF-8, and no room at all */
    CHECK(mgmt_win_utf8_to_wide("bad\xff", w, IF_MAX_STRING_SIZE + 1) == -1);
    CHECK(mgmt_win_utf8_to_wide("\xe6\x97", w, IF_MAX_STRING_SIZE + 1) == -1);
    CHECK(mgmt_win_utf8_to_wide("Ethernet", w, 0) == -1);

    /* An 11-character name is 33 bytes of UTF-8; it once fitted the 32-byte
     * name buffers only after conversion to CP932. It is now taken as UTF-8 on
     * any code page: 11 characters and the NUL, not one unit less. */
    const char *name =
        "\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e\xe3\x81\xae"
        "\xe3\x83\x8d\xe3\x83\x83\xe3\x83\x88\xe3\x83\xaf"
        "\xe3\x83\xbc\xe3\x82\xaf\xe5\x90\x8d"; /* 日本語のネットワーク名 */
    CHECK(strlen(name) == 33);
    CHECK(mgmt_win_utf8_to_wide(name, w, 12) == 0);
    CHECK(wcslen(w) == 11);
    CHECK(mgmt_win_utf8_to_wide(name, w, 11) == -1);

    printf("test_mgmt_win_charset: %d failed\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
