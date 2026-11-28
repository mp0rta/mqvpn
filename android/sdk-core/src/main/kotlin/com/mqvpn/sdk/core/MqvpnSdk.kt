// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.sdk.core

import com.mqvpn.sdk.core.model.LinkParse
import com.mqvpn.sdk.core.model.MqvpnLink
import com.mqvpn.sdk.core.model.linkKeyOrNull
import com.mqvpn.sdk.native_.NativeBridge

/**
 * Static utility methods for the mqvpn SDK.
 */
object MqvpnSdk {
    /** Get libmqvpn version string. */
    fun getVersion(): String = NativeBridge.versionString()

    /** Generate a random PSK key. */
    fun generateKey(): String = NativeBridge.generateKey() ?: ""

    /** Parses an mqvpn:// link with libmqvpn's parser. Does not trim [link]. */
    fun parseLink(link: String): LinkParse {
        val r = NativeBridge.linkParse(link) ?: return LinkParse.Invalid
        val key = linkKeyOrNull(r[2] as ByteArray) ?: return LinkParse.UnusableKey
        return LinkParse.Ok(MqvpnLink(r[0] as String, r[1] as Int, key, r[3] as String))
    }
}
