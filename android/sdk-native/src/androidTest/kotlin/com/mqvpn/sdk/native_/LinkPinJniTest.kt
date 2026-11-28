// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.sdk.native_

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith

private const val PIN = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

@RunWith(AndroidJUnit4::class)
class LinkPinJniTest {
    init { System.loadLibrary("mqvpn_jni") }

    @Test
    fun linkParse_full() {
        val r = NativeBridge.linkParse("mqvpn://203.0.113.5:8443?key=a%2Fb%3D&pin=$PIN")!!
        assertEquals("203.0.113.5", r[0]); assertEquals(8443, r[1])
        assertArrayEquals("a/b=".toByteArray(), r[2] as ByteArray); assertEquals(PIN, r[3])
    }

    @Test
    fun linkParse_defaults() {            // no port, no pin, bracketed IPv6
        val r = NativeBridge.linkParse("mqvpn://[2001:db8::1]?key=k")!!
        assertEquals("2001:db8::1", r[0]); assertEquals(443, r[1]); assertEquals("", r[3])
    }

    @Test
    fun linkParse_highBytesDoNotCrash() {
        assertArrayEquals(byteArrayOf(0xFF.toByte()), NativeBridge.linkParse("mqvpn://h?key=%FF")!![2] as ByteArray)
    }

    @Test
    fun linkParse_rejects() {
        for (bad in listOf("", "https://h?key=k", "mqvpn://h", "mqvpn://h?key=k&PIN=$PIN", "mqvpn://h?key=k;pin=$PIN",
            "mqvpn://h?key=k&pin=short", "mqvpn://h?key=k&", "mqvpn://h?key=k&x=1", "mqvpn://u@h?key=k", "mqvpn://h?key=a+b",
            "mqvpn://h?key=k\u0000"))
            assertNull(bad, NativeBridge.linkParse(bad))
    }

    @Test
    fun configSetServerPin_storesTheBytes() {
        val cfg = NativeBridge.configNew()
        try {
            assertNull(NativeBridgeTestSeams.nativeConfigServerPin(cfg))
            assertEquals(0, NativeBridge.configSetServerPin(cfg, PIN))
            assertArrayEquals(ByteArray(32), NativeBridgeTestSeams.nativeConfigServerPin(cfg))
            assertNotEquals(0, NativeBridge.configSetServerPin(cfg, "not-a-pin"))
            assertArrayEquals(ByteArray(32), NativeBridgeTestSeams.nativeConfigServerPin(cfg))   // a refused pin leaves the old one
        } finally { NativeBridge.configFree(cfg) }
    }

    @Test
    fun nullInputsAreRefusedNotCrashed() {      // Kotlin forbids null here; call through reflection
        val link = NativeBridge::class.java.getMethod("linkParse", String::class.java)
        assertNull(link.invoke(NativeBridge, null))
        val cfg = NativeBridge.configNew()
        try {
            val set = NativeBridge::class.java.getMethod("configSetServerPin", Long::class.javaPrimitiveType, String::class.java)
            assertNotEquals(0, set.invoke(NativeBridge, cfg, null))
        } finally { NativeBridge.configFree(cfg) }
    }
}
