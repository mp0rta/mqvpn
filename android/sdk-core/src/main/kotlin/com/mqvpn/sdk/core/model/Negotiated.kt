// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.sdk.core.model

/**
 * Whether a feature is in effect on the current connection, in mqvpn_neg_t
 * order. OFF: not asked for. REFUSED: the server did not take it.
 */
enum class Negotiation { OFF, ON, REFUSED }

/**
 * What the server took on the current connection; null = not known yet (no
 * tunnel). [hybrid] has no negotiation: ON means no refusal so far.
 */
data class Negotiated(
    val reorder: Negotiation? = null,
    val hybrid: Negotiation? = null,
)
