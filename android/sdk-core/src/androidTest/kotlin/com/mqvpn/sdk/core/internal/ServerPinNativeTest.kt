// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.sdk.core.internal

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.mqvpn.sdk.core.MqvpnSdk
import com.mqvpn.sdk.core.MqvpnTunnel
import com.mqvpn.sdk.core.model.LinkParse
import com.mqvpn.sdk.core.model.MqvpnConfig
import com.mqvpn.sdk.core.model.MqvpnLink
import com.mqvpn.sdk.native_.NativeBridge
import com.mqvpn.sdk.native_.NativeBridgeTestSeams
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith

private const val PIN = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

@RunWith(AndroidJUnit4::class)
class ServerPinNativeTest {
    private fun cfg(pin: String?, insecure: Boolean = false) =
        MqvpnConfig(serverAddress = "203.0.113.5", authKey = "k", insecure = insecure, serverPin = pin)

    @Test fun pinReachesTheNativeConfig() {
        val h = MqvpnTunnel.buildNativeConfig(cfg(PIN))
        try { assertArrayEquals(ByteArray(32), NativeBridgeTestSeams.nativeConfigServerPin(h)) } finally { NativeBridge.configFree(h) }
    }

    @Test fun noPinMeansNoneInTheNativeConfig() {
        for (p in listOf(null, "")) {
            val h = MqvpnTunnel.buildNativeConfig(cfg(p))
            try { assertNull(NativeBridgeTestSeams.nativeConfigServerPin(h)) } finally { NativeBridge.configFree(h) }
        }
    }

    @Test fun malformedPinFailsInsteadOfConnectingUnpinned() {
        val e = assertThrows(IllegalArgumentException::class.java) { MqvpnTunnel.buildNativeConfig(cfg("short")) }
        assertFalse(e.message!!.contains("short"))
    }

    @Test fun pinWithInsecureIsRefused() {
        assertThrows(IllegalArgumentException::class.java) { MqvpnTunnel.buildNativeConfig(cfg(PIN, insecure = true)) }
    }

    @Test fun parseLinkMatchesTheLibrary() {
        assertEquals(LinkParse.Ok(MqvpnLink("vpn.example.com", 443, "a/b=", PIN)), MqvpnSdk.parseLink("mqvpn://vpn.example.com?key=a%2Fb%3D&pin=$PIN"))
        assertEquals(LinkParse.Invalid, MqvpnSdk.parseLink("mqvpn://h?key=k&PIN=$PIN"))
        assertEquals(LinkParse.Invalid, MqvpnSdk.parseLink(" mqvpn://h?key=k")) // no trimming here
        assertEquals(LinkParse.UnusableKey, MqvpnSdk.parseLink("mqvpn://h?key=%FF"))
    }
}
