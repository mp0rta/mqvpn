// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_mgmt_group.c — the verdict on a Windows SocketGroup lookup
 * (src/platform/windows/mgmt_group.c, portable C).
 */
#undef NDEBUG
#include "mgmt_group.h"

#include <assert.h>
#include <stdio.h>

int
main(void)
{
    /* a local group: SidTypeAlias found on this computer */
    assert(mgmt_group_check(4, "DESKTOP-1", "DESKTOP-1") == MGMT_GROUP_OK);
    assert(mgmt_group_check(4, "desktop-1", "DESKTOP-1") == MGMT_GROUP_OK);
    /* a built-in alias such as Users */
    assert(mgmt_group_check(4, "BUILTIN", "DESKTOP-1") == MGMT_GROUP_FOREIGN_DOMAIN);
    /* a domain group (SidTypeGroup) */
    assert(mgmt_group_check(2, "CORP", "DESKTOP-1") == MGMT_GROUP_NOT_LOCAL_GROUP);
    /* an alias of another domain */
    assert(mgmt_group_check(4, "CORP", "DESKTOP-1") == MGMT_GROUP_FOREIGN_DOMAIN);
    /* a user account (SidTypeUser) */
    assert(mgmt_group_check(1, "DESKTOP-1", "DESKTOP-1") == MGMT_GROUP_NOT_LOCAL_GROUP);
    /* a prefix of the computer name is another name */
    assert(mgmt_group_check(4, "DESKTOP", "DESKTOP-1") == MGMT_GROUP_FOREIGN_DOMAIN);
    assert(mgmt_group_check(4, "DESKTOP-1", "DESKTOP") == MGMT_GROUP_FOREIGN_DOMAIN);
    puts("test_mgmt_group: ok");
    return 0;
}
