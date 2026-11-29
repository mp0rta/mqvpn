// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.app.ui

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.navigation.compose.rememberNavController
import com.mqvpn.app.ui.theme.MqvpnTheme
import dagger.hilt.android.AndroidEntryPoint

@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    private val settingsVm: SettingsViewModel by viewModels()

    // Returns the mqvpn:// link carried by a VIEW intent and replaces the activity's own
    // intent, so a later recreation cannot read the link again.
    private fun takeLink(i: Intent?): String? {
        if (i?.action != Intent.ACTION_VIEW || i.data?.scheme != "mqvpn") return null
        setIntent(Intent(Intent.ACTION_MAIN))
        return i.dataString
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        takeLink(intent)?.let(settingsVm::offerLink)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Always taken, offered only on a fresh start: rotation must not replay the link.
        // A task reopened from Recents replays its original VIEW intent: sanitize it, never offer it.
        val fromHistory = (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) != 0
        val link = takeLink(intent)
        if (savedInstanceState == null && !fromHistory && link != null) settingsVm.offerLink(link)
        enableEdgeToEdge()
        setContent {
            MqvpnTheme {
                // Activity-scoped: resolved here, outside NavHost. MqvpnViewModel.onCleared
                // destroys the singleton manager, so it must never be scoped to a
                // NavBackStackEntry (it would be torn down on every back-navigation).
                val vm: MqvpnViewModel = hiltViewModel()
                AppShell(vm, this@MainActivity.settingsVm, rememberNavController())
            }
        }
    }
}
