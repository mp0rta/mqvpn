// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_mgmt_win_charset.c — adapter names between the ANSI code page and
 * UTF-8 (src/platform/windows/mgmt_win_charset.c). Own checks, not assert().
 */
#include "mgmt_win_charset.h"

#include <stdio.h>
#include <string.h>
#include <windows.h>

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

    /* Japanese Windows: an 11-character name is 33 bytes in UTF-8 and 22 in
     * CP932, so it fits the 32-byte name buffers only after the conversion */
    if (GetACP() == 932) {
        const char *name =
            "\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e\xe3\x81\xae"
            "\xe3\x83\x8d\xe3\x83\x83\xe3\x83\x88\xe3\x83\xaf"
            "\xe3\x83\xbc\xe3\x82\xaf\xe5\x90\x8d"; /* 日本語のネットワーク名 */
        CHECK(strlen(name) == 33);
        CHECK(mgmt_win_utf8_to_acp(name, acp, 32) == 0);
        CHECK(strlen(acp) == 22);
        mgmt_win_acp_to_utf8(acp, utf8, sizeof(utf8));
        CHECK(strcmp(utf8, name) == 0);
    } else {
        printf("test_mgmt_win_charset: code page %u, the CP932 case is skipped\n",
               GetACP());
    }

    printf("test_mgmt_win_charset: %d failed\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
