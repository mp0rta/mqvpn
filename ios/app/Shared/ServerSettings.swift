// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

import Foundation

/// Runtime server config, persisted in providerConfiguration alongside reorder
/// settings. Mirrors ReorderSettings' validation-on-read discipline. The PSK is
/// the exception: providerConfiguration is stored unencrypted, so `authKey`
/// lives in the keychain (PSKStore) and the caller passes it in.
struct ServerSettings: Equatable, ProviderConfigSection {
    let host: String        // hostname or IP literal
    let port: Int
    let serverName: String  // TLS SNI / cert verify name; "" = use host (client.conf ServerName parity)
    let authKey: String     // "" = no Authorization header
    let insecure: Bool
    /// Server public-key pin, stored EXACTLY as given (not trimmed: trimming would turn a
    /// damaged pin such as " " into "no pin"). "" = none.
    let pin: String

    /// Trims host + serverName + authKey at construction (Android ConnectScreen parity).
    init(host: String, port: Int, serverName: String, authKey: String, insecure: Bool, pin: String = "") {
        self.host = host.trimmingCharacters(in: .whitespacesAndNewlines)
        self.port = port
        self.serverName = serverName.trimmingCharacters(in: .whitespacesAndNewlines)
        self.authKey = authKey.trimmingCharacters(in: .whitespacesAndNewlines)
        self.insecure = insecure
        self.pin = pin
    }

    enum PinUse: Equatable { case none, use(String), refuse }

    /// What the engine must do with the pin. `.refuse` = do not start: the pin cannot be
    /// combined with `insecure`, and a pin holding U+0000 would reach C as a shorter string.
    var pinUse: PinUse {
        if pin.isEmpty { return .none }
        if insecure || pin.utf8.contains(0) { return .refuse }
        return .use(pin)
    }

    static let emptyDraft = ServerSettings(host: "", port: 443, serverName: "",
                                           authKey: "", insecure: false)

    private enum Key {
        static let host = "serverHost", port = "serverPort"
        static let serverName = "serverName"
        static let insecure = "tlsInsecure"
        static let pin = "serverPin"
        static let all = [host, port, serverName, insecure, pin]
    }

    /// EXISTENCE check (not typed parse): a present-but-wrong-type key must
    /// route to corrupt (reported), never absent (first run, silent).
    static func serverKeysPresent(in dict: [String: Any]?) -> Bool {
        guard let dict else { return false }
        return Key.all.contains { dict[$0] != nil }
    }

    /// All-or-nothing validated read. Reuses ReorderSettings' NSNumber discipline.
    /// serverName only: an ABSENT key reads as "" (configs saved before the key
    /// existed stay valid); a present-but-wrong-type key is still corrupt.
    init?(providerConfiguration dict: [String: Any]?, authKey: String) {
        guard let dict,
              let host = dict[Key.host] as? String,
              !host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let portN = dict[Key.port] as? NSNumber, let port = ReorderSettings.exactInt(portN),
              (1...65535).contains(port),
              let insecureN = dict[Key.insecure] as? NSNumber, ReorderSettings.isBool(insecureN)
        else { return nil }
        let rawName = dict[Key.serverName]
        guard rawName == nil || rawName is String else { return nil }
        let rawPin = dict[Key.pin]   // optional like serverName
        guard rawPin == nil || rawPin is String else { return nil }
        self.init(host: host, port: port, serverName: (rawName as? String) ?? "",
                  authKey: authKey, insecure: insecureN.boolValue, pin: (rawPin as? String) ?? "")
    }

    func merged(into dict: inout [String: Any]) {
        dict[Key.host] = host
        dict[Key.port] = NSNumber(value: port)
        dict[Key.serverName] = serverName
        dict[Key.insecure] = NSNumber(value: insecure)
        dict[Key.pin] = pin
    }

    var isValid: Bool {
        !host.isEmpty && (1...65535).contains(port)   // host already trimmed in init
    }
}
