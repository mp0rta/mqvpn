// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.sdk.core.model

import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

data class MqvpnLink(val host: String, val port: Int, val authKey: String, /** "" = no pin */ val pin: String) {
    override fun toString() = "MqvpnLink($host:$port)" // never the key
}

sealed interface LinkParse {
    data class Ok(val link: MqvpnLink) : LinkParse

    /** Not an mqvpn link (libmqvpn rejected it). */
    data object Invalid : LinkParse

    /** A valid link whose key this SDK cannot carry in a String without changing its bytes. */
    data object UnusableKey : LinkParse
}

/**
 * The key as a String, or null unless [bytes] is well-formed UTF-8 of BMP characters only
 * (JNI passes strings as modified UTF-8, which differs outside the BMP).
 */
internal fun linkKeyOrNull(bytes: ByteArray): String? {
    val s = try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(java.nio.ByteBuffer.wrap(bytes)).toString()
    } catch (e: CharacterCodingException) {
        return null
    }
    return if (s.any { it.isSurrogate() }) null else s
}
