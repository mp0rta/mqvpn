// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.sdk.core

import com.mqvpn.sdk.core.model.MqvpnLink
import com.mqvpn.sdk.core.model.linkKeyOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class MqvpnLinkTest {
    @Test fun `key bytes decode only when the String round-trips through JNI`() {
        assertEquals("a/b=", linkKeyOrNull("a/b=".toByteArray()))
        assertEquals("p\u00e4 \u30b9", linkKeyOrNull("p\u00e4 \u30b9".toByteArray()))  // BMP, inner space kept
        assertEquals(" k ", linkKeyOrNull(" k ".toByteArray()))  // whitespace is the app's call, not the SDK's
        assertNull(linkKeyOrNull(byteArrayOf(0xFF.toByte())))  // malformed
        assertNull(linkKeyOrNull(byteArrayOf(0xC3.toByte())))  // truncated
        assertNull(linkKeyOrNull("\uD83D\uDE00".toByteArray()))  // outside the BMP
    }

    @Test fun `toString never shows the key or the pin`() {
        val s = MqvpnLink("h", 443, "SECRETKEY", "PINPINPIN").toString()
        assertFalse(s.contains("SECRETKEY"))
        assertFalse(s.contains("PINPINPIN"))
    }
}
