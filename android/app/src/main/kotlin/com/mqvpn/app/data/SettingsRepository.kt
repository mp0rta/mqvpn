// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.app.data

import androidx.datastore.core.DataMigration
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.map
import java.io.IOException
import javax.inject.Inject
import javax.inject.Singleton

/**
 * DataStore-Preferences-backed persistence for [DemoSettings]. Each field
 * maps to its own preference key; a missing key falls back to that field's
 * [DemoSettings] default, so partial or never-written stores still produce a
 * fully-populated model.
 */
@Singleton
class SettingsRepository @Inject constructor(
    private val dataStore: DataStore<Preferences>,
) {
    // Adding a DemoSettings field = key here + read (settings map) + write
    // (save) + round-trip test entry in SettingsRepositoryTest.
    private object Keys {
        val SERVER_ADDRESS = stringPreferencesKey("server_address")
        val SERVER_PORT = intPreferencesKey("server_port")
        val TLS_SERVER_NAME = stringPreferencesKey("tls_server_name")
        val AUTH_KEY = stringPreferencesKey("auth_key")
        val INSECURE = booleanPreferencesKey("insecure")
        val KILL_SWITCH = booleanPreferencesKey("kill_switch")
        val REORDER_ENABLED = booleanPreferencesKey("reorder_enabled")
        val REORDER_PROFILE = stringPreferencesKey("reorder_profile")
        val REORDER_PORTS = stringPreferencesKey("reorder_ports")
        val REDUNDANT_ENABLED = booleanPreferencesKey("redundant_enabled")
        val REDUNDANT_PORTS = stringPreferencesKey("redundant_ports")
        val HYBRID_ENABLED = booleanPreferencesKey("hybrid_enabled")
        val HYBRID_TCP_MODE = stringPreferencesKey("hybrid_tcp_mode")
        val BLUETOOTH_PATH_ENABLED = booleanPreferencesKey("bluetooth_path_enabled")
        val PATH_WIFI = booleanPreferencesKey("path_wifi")
        val PATH_CELLULAR = booleanPreferencesKey("path_cellular")
        val PATH_ETHERNET = booleanPreferencesKey("path_ethernet")
        val AUTO_RECONNECT = booleanPreferencesKey("auto_reconnect")
        val SCHEDULER = stringPreferencesKey("scheduler")
        val BACKUP_PATHS = stringSetPreferencesKey("backup_paths")
        val SERVER_PIN = stringPreferencesKey("server_pin")
        val PMTUD = booleanPreferencesKey("pmtud")
        val SCHEMA = intPreferencesKey("settings_schema_version")
    }

    companion object {
        private const val SCHEMA_VERSION = 1

        /**
         * v0 -> v1: builds up to 0.16.0 shipped with the Insecure toggle ON
         * by default, so every saved store carries insecure=true even when
         * the user never touched the toggle. Drop the key once so those
         * stores fall back to the secure default; the version stamp makes a
         * later explicit opt-in stick.
         */
        val MIGRATIONS: List<DataMigration<Preferences>> = listOf(
            object : DataMigration<Preferences> {
                override suspend fun shouldMigrate(currentData: Preferences): Boolean =
                    (currentData[Keys.SCHEMA] ?: 0) < SCHEMA_VERSION

                override suspend fun migrate(currentData: Preferences): Preferences {
                    val prefs = currentData.toMutablePreferences()
                    prefs.remove(Keys.INSECURE)
                    prefs[Keys.SCHEMA] = SCHEMA_VERSION
                    return prefs.toPreferences()
                }

                override suspend fun cleanUp() {}
            },
        )
    }

    val settings: Flow<DemoSettings> = dataStore.data
        .catch { if (it is IOException) emit(emptyPreferences()) else throw it }
        .map { prefs ->
            val defaults = DemoSettings()
            DemoSettings(
                serverAddress = prefs[Keys.SERVER_ADDRESS] ?: defaults.serverAddress,
                serverPort = prefs[Keys.SERVER_PORT] ?: defaults.serverPort,
                tlsServerName = prefs[Keys.TLS_SERVER_NAME] ?: defaults.tlsServerName,
                authKey = prefs[Keys.AUTH_KEY] ?: defaults.authKey,
                insecure = prefs[Keys.INSECURE] ?: defaults.insecure,
                killSwitch = prefs[Keys.KILL_SWITCH] ?: defaults.killSwitch,
                reorderEnabled = prefs[Keys.REORDER_ENABLED] ?: defaults.reorderEnabled,
                reorderProfile = prefs[Keys.REORDER_PROFILE] ?: defaults.reorderProfile,
                reorderPorts = prefs[Keys.REORDER_PORTS] ?: defaults.reorderPorts,
                redundantEnabled = prefs[Keys.REDUNDANT_ENABLED] ?: defaults.redundantEnabled,
                redundantPorts = prefs[Keys.REDUNDANT_PORTS] ?: defaults.redundantPorts,
                hybridEnabled = prefs[Keys.HYBRID_ENABLED] ?: defaults.hybridEnabled,
                hybridTcpMode = prefs[Keys.HYBRID_TCP_MODE] ?: defaults.hybridTcpMode,
                bluetoothPathEnabled = prefs[Keys.BLUETOOTH_PATH_ENABLED] ?: defaults.bluetoothPathEnabled,
                pathWifi = prefs[Keys.PATH_WIFI] ?: defaults.pathWifi,
                pathCellular = prefs[Keys.PATH_CELLULAR] ?: defaults.pathCellular,
                pathEthernet = prefs[Keys.PATH_ETHERNET] ?: defaults.pathEthernet,
                autoReconnect = prefs[Keys.AUTO_RECONNECT] ?: defaults.autoReconnect,
                scheduler = prefs[Keys.SCHEDULER] ?: defaults.scheduler,
                backupPaths = prefs[Keys.BACKUP_PATHS] ?: defaults.backupPaths,
                serverPin = prefs[Keys.SERVER_PIN] ?: defaults.serverPin,
                pmtud = prefs[Keys.PMTUD] ?: defaults.pmtud,
            )
        }

    suspend fun save(newSettings: DemoSettings) {
        dataStore.edit { prefs ->
            prefs[Keys.SERVER_ADDRESS] = newSettings.serverAddress
            prefs[Keys.SERVER_PORT] = newSettings.serverPort
            prefs[Keys.TLS_SERVER_NAME] = newSettings.tlsServerName
            prefs[Keys.SERVER_PIN] = newSettings.serverPin
            prefs[Keys.AUTH_KEY] = newSettings.authKey
            prefs[Keys.INSECURE] = newSettings.insecure
            prefs[Keys.KILL_SWITCH] = newSettings.killSwitch
            prefs[Keys.REORDER_ENABLED] = newSettings.reorderEnabled
            prefs[Keys.REORDER_PROFILE] = newSettings.reorderProfile
            prefs[Keys.REORDER_PORTS] = newSettings.reorderPorts
            prefs[Keys.REDUNDANT_ENABLED] = newSettings.redundantEnabled
            prefs[Keys.REDUNDANT_PORTS] = newSettings.redundantPorts
            prefs[Keys.HYBRID_ENABLED] = newSettings.hybridEnabled
            prefs[Keys.HYBRID_TCP_MODE] = newSettings.hybridTcpMode
            prefs[Keys.BLUETOOTH_PATH_ENABLED] = newSettings.bluetoothPathEnabled
            prefs[Keys.PATH_WIFI] = newSettings.pathWifi
            prefs[Keys.PATH_CELLULAR] = newSettings.pathCellular
            prefs[Keys.PATH_ETHERNET] = newSettings.pathEthernet
            prefs[Keys.AUTO_RECONNECT] = newSettings.autoReconnect
            prefs[Keys.SCHEDULER] = newSettings.scheduler
            prefs[Keys.BACKUP_PATHS] = newSettings.backupPaths
            prefs[Keys.PMTUD] = newSettings.pmtud
        }
    }
}
