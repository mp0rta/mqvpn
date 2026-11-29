// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.sdk.core

import android.os.Parcel
import com.mqvpn.sdk.core.model.MqvpnConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class MqvpnConfigTest {

    @Test fun `serverPin survives the JSON round trip`() {
        val c = MqvpnConfig(serverAddress = "h", authKey = "k", serverPin = PIN)
        assertEquals(PIN, MqvpnConfig.fromJson(c.toJson()).serverPin)
    }

    @Test fun `JSON written before serverPin existed reads as no pin`() {
        assertNull(MqvpnConfig.fromJson("""{"serverAddress":"h","authKey":"k"}""").serverPin)
    }

    @Test
    fun `default config has expected values`() {
        val config = MqvpnConfig(
            serverAddress = "vpn.example.com",
            authKey = "test-key",
        )
        assertEquals(443, config.serverPort)
        assertEquals(null, config.tlsServerName)
        assertFalse(config.insecure)
        assertTrue(config.multipathEnabled)
        assertEquals(MqvpnConfig.Scheduler.MIN_RTT, config.scheduler)
        assertFalse(config.requestServerScheduler)
        assertEquals(MqvpnConfig.LogLevel.INFO, config.logLevel)
        assertTrue(config.reconnect)
        assertEquals(5, config.reconnectIntervalSec)
        assertFalse(config.killSwitch)
    }

    @Test
    fun `json round-trip preserves config`() {
        val config = MqvpnConfig(
            serverAddress = "10.0.0.1",
            serverPort = 8443,
            tlsServerName = "vpn.example.com",
            authKey = "secret-key-123",
            insecure = true,
            multipathEnabled = false,
            scheduler = MqvpnConfig.Scheduler.WLB,
            logLevel = MqvpnConfig.LogLevel.DEBUG,
            reconnect = false,
            reconnectIntervalSec = 10,
            killSwitch = true,
        )

        val json = config.toJson()
        val restored = MqvpnConfig.fromJson(json)
        assertEquals(config, restored)
    }

    @Test
    fun `scheduler native values are correct`() {
        assertEquals(0, MqvpnConfig.Scheduler.MIN_RTT.native)
        assertEquals(1, MqvpnConfig.Scheduler.WLB.native)
        assertEquals(2, MqvpnConfig.Scheduler.BACKUP_FEC.native)
        assertEquals(3, MqvpnConfig.Scheduler.WLB_UDP_PIN.native)
        assertEquals(4, MqvpnConfig.Scheduler.FAILOVER.native)
    }

    @Test
    fun `cc native values match mqvpn_cc_t`() {
        assertEquals(0, MqvpnConfig.CongestionControl.BBR2.native)
        assertEquals(1, MqvpnConfig.CongestionControl.BBR.native)
        assertEquals(2, MqvpnConfig.CongestionControl.CUBIC.native)
    }

    @Test
    fun `cc defaults to bbr2 and survives json`() {
        assertEquals(MqvpnConfig.CongestionControl.BBR2, MqvpnConfig(serverAddress = "h", authKey = "k").cc)
        val c = MqvpnConfig(serverAddress = "h", authKey = "k", cc = MqvpnConfig.CongestionControl.BBR)
        assertEquals(c, MqvpnConfig.fromJson(c.toJson()))
        val old = MqvpnConfig.fromJson("""{"serverAddress":"h","authKey":"k"}""")
        assertEquals(MqvpnConfig.CongestionControl.BBR2, old.cc)
    }

    @Test
    fun `log level native values are correct`() {
        assertEquals(0, MqvpnConfig.LogLevel.DEBUG.native)
        assertEquals(1, MqvpnConfig.LogLevel.INFO.native)
        assertEquals(2, MqvpnConfig.LogLevel.WARN.native)
        assertEquals(3, MqvpnConfig.LogLevel.ERROR.native)
    }

    @Test
    fun reorderFields_defaultsAreOff() {
        val c = MqvpnConfig(serverAddress = "h", authKey = "k")
        assertFalse(c.reorderEnabled)
        assertEquals(MqvpnConfig.ReorderProfile.CELLULAR_BOND, c.reorderProfile)
        assertTrue(c.reorderPorts.isEmpty())
    }

    @Test
    fun redundantFields_defaultsAreOff() {
        val c = MqvpnConfig(serverAddress = "h", authKey = "k")
        assertFalse(c.redundantEnabled)
        assertTrue(c.redundantPorts.isEmpty())
    }

    @Test
    fun reorderFields_jsonRoundTrip() {
        val c = MqvpnConfig(serverAddress = "h", authKey = "k",
            reorderEnabled = true, reorderProfile = MqvpnConfig.ReorderProfile.FIBER_LTE,
            reorderPorts = listOf(443, 853))
        val back = MqvpnConfig.fromJson(c.toJson())
        assertEquals(c, back)
        assertEquals(4, back.reorderProfile.native)
    }

    @Test
    fun oldJsonWithoutReorderFields_decodesWithDefaults() {
        val oldJson = """{"serverAddress":"h","authKey":"k"}"""
        val c = MqvpnConfig.fromJson(oldJson)
        assertFalse(c.reorderEnabled)
        assertTrue(c.reorderPorts.isEmpty())
    }

    @Test
    fun reorderFields_parcelRoundTrip() {
        val c = MqvpnConfig(serverAddress = "h", authKey = "k",
            reorderEnabled = true, reorderProfile = MqvpnConfig.ReorderProfile.FIBER_LTE,
            reorderPorts = listOf(443, 853))
        val p = Parcel.obtain()
        p.writeParcelable(c, 0)
        p.setDataPosition(0)
        @Suppress("DEPRECATION")
        val back = p.readParcelable<MqvpnConfig>(MqvpnConfig::class.java.classLoader)
        p.recycle()
        assertEquals(c, back)
    }

    @Test
    fun hybridFields_defaultsAreOff() {
        val c = MqvpnConfig(serverAddress = "h", authKey = "k")
        assertFalse(c.hybridEnabled)
        assertEquals(MqvpnConfig.HybridTcpMode.AUTO, c.hybridTcpMode)
    }

    @Test
    fun hybridFields_jsonRoundTrip() {
        val c = MqvpnConfig(serverAddress = "h", authKey = "k",
            hybridEnabled = true, hybridTcpMode = MqvpnConfig.HybridTcpMode.RAW)
        val back = MqvpnConfig.fromJson(c.toJson())
        assertEquals(c, back)
        assertEquals(1, back.hybridTcpMode.native)
    }

    @Test
    fun `hybrid tcp mode native values are correct`() {
        assertEquals(0, MqvpnConfig.HybridTcpMode.STREAM.native)
        assertEquals(1, MqvpnConfig.HybridTcpMode.RAW.native)
        assertEquals(2, MqvpnConfig.HybridTcpMode.AUTO.native)
    }

    @Test
    fun oldJsonWithoutHybridFields_decodesWithDefaults() {
        val oldJson = """{"serverAddress":"h","authKey":"k"}"""
        val c = MqvpnConfig.fromJson(oldJson)
        assertFalse(c.hybridEnabled)
        assertEquals(MqvpnConfig.HybridTcpMode.AUTO, c.hybridTcpMode)
    }

    @Test
    fun hybridFields_parcelRoundTrip() {
        val c = MqvpnConfig(serverAddress = "h", authKey = "k",
            hybridEnabled = true, hybridTcpMode = MqvpnConfig.HybridTcpMode.RAW)
        val p = Parcel.obtain()
        p.writeParcelable(c, 0)
        p.setDataPosition(0)
        @Suppress("DEPRECATION")
        val back = p.readParcelable<MqvpnConfig>(MqvpnConfig::class.java.classLoader)
        p.recycle()
        assertEquals(c, back)
    }

    @Test
    fun bluetoothPath_defaultsToOff() {
        assertFalse(MqvpnConfig(serverAddress = "h", authKey = "k").bluetoothPathEnabled)
    }

    @Test
    fun bluetoothPath_jsonRoundTrip() {
        val c = MqvpnConfig(serverAddress = "h", authKey = "k", bluetoothPathEnabled = true)
        assertEquals(c, MqvpnConfig.fromJson(c.toJson()))
    }

    @Test
    fun oldJsonWithoutBluetoothPath_decodesWithDefault() {
        val oldJson = """{"serverAddress":"h","authKey":"k"}"""
        assertFalse(MqvpnConfig.fromJson(oldJson).bluetoothPathEnabled)
    }

    @Test
    fun pathBackup_defaultsToCellularOnly() {
        for (c in listOf(
            MqvpnConfig(serverAddress = "h", authKey = "k"),
            MqvpnConfig.fromJson("""{"serverAddress":"h","authKey":"k"}"""),
        )) {
            assertTrue(c.cellularPathBackup)
            assertFalse(c.wifiPathBackup || c.ethernetPathBackup || c.bluetoothPathBackup)
        }
    }

    @Test
    fun pathBackup_jsonRoundTrip() {
        val c = MqvpnConfig(serverAddress = "h", authKey = "k", wifiPathBackup = true, cellularPathBackup = false)
        assertEquals(c, MqvpnConfig.fromJson(c.toJson()))
    }
}

private const val PIN = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
