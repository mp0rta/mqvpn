// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

import Foundation

/// A parsed mqvpn:// connection link. `pin` is "" when the link carries none.
struct ConnectLink: Equatable {
    let host: String
    let port: Int
    let authKey: String
    let pin: String
}

enum LinkParse: Equatable {
    case ok(ConnectLink)
    case invalid
    /// Syntactically valid, but the key cannot be stored as-is (bad UTF-8 or
    /// surrounding whitespace that ServerSettings would trim).
    case unusableKey
}
