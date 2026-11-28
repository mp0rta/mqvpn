// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogWindowProvider
import com.mqvpn.app.ui.theme.LocalMqColors
import kotlinx.coroutines.launch

@Composable
fun LinkPromptDialog(prompt: LinkPrompt, current: String?, canApply: Boolean, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    val c = LocalMqColors.current
    when (prompt) {
        is LinkPrompt.Confirm -> AlertDialog(
            onDismissRequest = onDismiss,
            containerColor = c.card,
            title = { Text("Add this server?", color = c.text, fontSize = 17.sp, fontWeight = FontWeight.SemiBold) },
            text = {
                DropObscuredTouches()
                Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    InfoRow("Server", prompt.server)
                    InfoRow("Security", if (prompt.pinned) "Server key pinned" else "Verified by certificate")
                    if (current != null) Text("This replaces your current server ($current).", color = c.t2, fontSize = 12.sp, lineHeight = 17.sp)
                    if (!canApply) Text("Disconnect first", color = c.orange, fontSize = 12.sp)
                    prompt.error?.takeIf { it != "Disconnect first" }?.let { Text(it, color = c.red, fontSize = 12.sp) }
                }
            },
            confirmButton = {
                TextButton(onConfirm, enabled = canApply && !prompt.busy) { Text("Use server", color = c.accent) }
            },
            dismissButton = { TextButton(onDismiss) { Text("Cancel", color = c.accent) } },
        )
        is LinkPrompt.Rejected -> AlertDialog(
            onDismissRequest = onDismiss,
            containerColor = c.card,
            text = {
                DropObscuredTouches()
                Text(prompt.message, color = c.text, fontSize = 14.sp)
            },
            confirmButton = { TextButton(onDismiss) { Text("OK", color = c.accent) } },
        )
    }
}

/** Called from inside dialog content: the dialog's own window drops touches while another app's window covers it. */
@Composable
private fun DropObscuredTouches() {
    val v = LocalView.current
    DisposableEffect(v) {
        (v.parent as? DialogWindowProvider)?.window?.decorView?.filterTouchesWhenObscured = true
        onDispose {}
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    val c = LocalMqColors.current
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(label, color = c.t2, fontSize = 13.sp)
        Text(value, color = c.text, fontSize = 13.sp, fontWeight = FontWeight.Medium)
    }
}

/** Reads the clipboard only when tapped; always enabled so a connected user gets the "Disconnect first" answer. */
@Composable
fun PasteLinkButton(settingsVm: SettingsViewModel, modifier: Modifier = Modifier) {
    val c = LocalMqColors.current
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    TextButton(
        {
            scope.launch {
                val text = clipboard.getClipEntry()?.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
                settingsVm.offerLink(text ?: "")
            }
        },
        modifier,
    ) { Text("Paste connection link", color = c.accent, fontSize = 13.sp) }
}
