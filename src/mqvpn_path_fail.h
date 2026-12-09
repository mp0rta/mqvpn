// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_PATH_FAIL_H
#define MQVPN_PATH_FAIL_H

/* Type of mqvpn_client_get_path_fail (mqvpn_internal.h) and of the path slot's
 * fail field (path_entry_internal.h). Standalone so the slot does not pull in
 * the whole internal surface.
 *
 * Why a path did not come up or was closed. Kept until the path becomes
 * ACTIVE or STANDBY, or its slot is reused; a SEND only until the next
 * connection attempt starts. */
typedef enum {
    MQVPN_PATH_FAIL_NONE = 0,
    MQVPN_PATH_FAIL_NO_ANSWER, /* the handshake stalled with this path as primary */
    MQVPN_PATH_FAIL_SEND,      /* the transport refused a send before the path came up */
    MQVPN_PATH_FAIL_DROPPED,   /* the platform dropped it; *reason says why */
} mqvpn_path_fail_t;

#endif
