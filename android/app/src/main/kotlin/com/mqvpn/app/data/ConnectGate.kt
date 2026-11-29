// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.app.data

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import javax.inject.Inject
import javax.inject.Singleton

/**
 * True from the Connect tap until the app has handed the config to the service, or the attempt was abandoned.
 * Written only by MqvpnViewModel. From the handoff on, the session state locks the settings.
 */
@Singleton
class ConnectGate @Inject constructor() {
    private val _requested = MutableStateFlow(false)
    val requested: StateFlow<Boolean> = _requested.asStateFlow()

    fun begin() { _requested.value = true }

    fun end() { _requested.value = false }
}
