// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mgmt_group.c — see mgmt_group.h. No Windows headers: the decision is
 * tested on every OS, the lookup itself lives in mgmt_listen.c.
 */
#include "mgmt_group.h"

#define SID_TYPE_ALIAS 4 /* SidTypeAlias: a group local to one computer */

static int
ascii_lower(int c)
{
    return c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c;
}

static int
ascii_eq_nocase(const char *a, const char *b)
{
    for (; *a && *b; a++, b++)
        if (ascii_lower((unsigned char)*a) != ascii_lower((unsigned char)*b)) return 0;
    return *a == *b;
}

mgmt_group_verdict_t
mgmt_group_check(int sid_use, const char *domain, const char *computer)
{
    if (sid_use != SID_TYPE_ALIAS) return MGMT_GROUP_NOT_LOCAL_GROUP;
    /* BUILTIN aliases (Users, ...) and other domains' aliases are not ours */
    if (!domain || !computer || !ascii_eq_nocase(domain, computer))
        return MGMT_GROUP_FOREIGN_DOMAIN;
    return MGMT_GROUP_OK;
}
