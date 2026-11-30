// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

import Foundation

enum LinkParser {
    /// Parses with libmqvpn's mqvpn_link_parse(). Does not trim `text`.
    static func parse(_ text: String) -> LinkParse {
        // A Swift String stops at U+0000 on the way to C: refuse instead of truncating.
        if text.utf8.contains(0) { return .invalid }
        var l = mqvpn_link_t()
        l.struct_size = UInt32(MemoryLayout<mqvpn_link_t>.size)
        defer { l = mqvpn_link_t() }
        guard mqvpn_link_parse(text, &l) == Int32(MQVPN_OK.rawValue) else { return .invalid }
        func field<T>(_ arr: T) -> [UInt8] {
            withUnsafeBytes(of: arr) { Array($0.prefix { $0 != 0 }) }
        }
        let host = String(decoding: field(l.host), as: UTF8.self)
        let pin = String(decoding: field(l.pin), as: UTF8.self)
        guard let key = String(validatingUTF8: field(l.auth_key).map { CChar(bitPattern: $0) } + [0]),
              key == key.trimmingCharacters(in: .whitespacesAndNewlines)
        else { return .unusableKey }
        return .ok(ConnectLink(host: host, port: Int(l.port), authKey: key, pin: pin))
    }
}
