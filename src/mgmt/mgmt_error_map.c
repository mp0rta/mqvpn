// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "mgmt_provider.h"

#include "cmp_error.h"

int
mgmt_error_from_mqvpn(mqvpn_error_t err)
{
    switch (err) {
    case MQVPN_ERR_TLS: return CMP_E_TLS_HANDSHAKE_FAILED;
    case MQVPN_ERR_AUTH: return CMP_E_AUTH_FAILED;
    case MQVPN_ERR_TIMEOUT: return CMP_E_SERVER_UNREACHABLE;
    case MQVPN_ERR_CLOSED: return CMP_E_CONNECTION_CLOSED;
    case MQVPN_ERR_PROTOCOL: return CMP_E_PROTOCOL_UNSUPPORTED;
    default: return CMP_E_ENGINE_FAILED;
    }
}
