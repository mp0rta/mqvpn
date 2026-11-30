// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.app.data

import com.mqvpn.sdk.core.model.LinkParse

/** Seam over [com.mqvpn.sdk.core.MqvpnSdk.parseLink] (a JNI call) so view models stay JVM-testable. */
fun interface LinkParser {
    fun parse(link: String): LinkParse
}
