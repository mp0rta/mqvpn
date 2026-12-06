// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mgmt_group.h — whether a Windows SocketGroup lookup names a local group of
 * this computer (portable C, so the unit test runs on every OS).
 */
#ifndef MQVPN_MGMT_GROUP_H
#define MQVPN_MGMT_GROUP_H

typedef enum {
    MGMT_GROUP_OK = 0,
    MGMT_GROUP_NOT_LOCAL_GROUP,
    MGMT_GROUP_FOREIGN_DOMAIN
} mgmt_group_verdict_t;

/* sid_use: the SID_NAME_USE value LookupAccountNameW returned (SidTypeAlias = 4).
 * domain / computer: UTF-8, compared case-insensitively (ASCII). */
mgmt_group_verdict_t mgmt_group_check(int sid_use, const char *domain,
                                      const char *computer);

#endif /* MQVPN_MGMT_GROUP_H */
