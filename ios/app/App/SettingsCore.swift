// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

import Foundation

struct ReorderDraft: Equatable {
    var enabled = false
    var profile = ReorderSettings.profileCellularBond
    var portsText = ""
}

/// Everything the Settings screen edits. Port fields keep the RAW text so an
/// invalid edit ("443,bad") is representable, shows its error and blocks
/// autosave; validated values derive at persist time.
struct AppDraft: Equatable {
    var addressText = ""
    var tlsServerName = ""
    var authKey = ""
    var insecure = false
    var serverPin = ""
    var reorder = ReorderDraft()
    var hybrid = HybridSettings.disabled
    var split = SplitSettings(scheduler: nil, redundantEnabled: false,
                              redundantPorts: [], redundantPortsMalformed: false)
    var redundantPortsText = ""
    var protection = ProtectionSettings()
    var packetSize = PacketSizeSettings()
    var paths = PathPolicy()

    /// Fields that can carry a validation error.
    enum Field: Hashable { case address, reorderPorts, redundantPorts, paths }

    static let errAddress = "Enter a server address"
    static let errPort = "Port must be 1-65535"
    static let errReorderPorts = "Enter at least one valid port"
    static let errRedundantPorts = "Enter ports as a comma-separated list (1-65535)"
    static let errPaths = "Turn on at least one connection type"

    /// nil = not a valid host[:port].
    var server: (host: String, port: Int)? { ServerAddressField.parse(addressText) }

    /// The server part of this draft, or nil while the address does not parse.
    func serverSettings() -> ServerSettings? {
        guard let a = server else { return nil }
        return ServerSettings(host: a.host, port: a.port, serverName: tlsServerName,
                              authKey: authKey, insecure: insecure, pin: serverPin)
    }

    /// Copies the server part of `s` into the draft (address text, TLS name, key, insecure, pin).
    mutating func setServer(_ s: ServerSettings) {
        addressText = ServerAddressField.format(host: s.host, port: s.port)
        tlsServerName = s.serverName; authKey = s.authKey; insecure = s.insecure; serverPin = s.pin
    }

    /// The server part of `link` replaces this draft's: address text, key, pin; insecure off; TLS name cleared.
    func withLink(_ link: ConnectLink) -> AppDraft {
        var d = self
        d.addressText = ServerAddressField.format(host: link.host, port: link.port)
        d.authKey = link.authKey; d.serverPin = link.pin
        d.insecure = false; d.tlsServerName = ""
        return d
    }

    /// The reorder ports that take effect: valid, unique, capped at maxRules.
    var reorderPorts: [Int] {
        Array(ReorderSettings.scanPorts(reorder.portsText).valid.prefix(ReorderSettings.maxRules))
    }

    /// SplitSettings to persist. A valid ports text always yields malformed=false
    /// (a user's valid edit never inherits a stale flag); an untouched malformed
    /// list (flag set, empty text) stays as-is so the provider keeps failing closed.
    var derivedSplit: SplitSettings {
        var s = split
        if s.redundantPortsMalformed && redundantPortsText.trimmingCharacters(in: .whitespaces).isEmpty {
            return s
        }
        if let ports = SplitSettings.parseRedundantPorts(redundantPortsText) {
            s.redundantPorts = ports
            s.redundantPortsMalformed = false
        }
        return s
    }

    func fieldErrors() -> [Field: String] {
        var e: [Field: String] = [:]
        if server == nil { e[.address] = Self.addressError(addressText) }
        if reorder.enabled && reorderPorts.isEmpty { e[.reorderPorts] = Self.errReorderPorts }
        if split.redundantEnabled && SplitSettings.parseRedundantPorts(redundantPortsText) == nil {
            e[.redundantPorts] = Self.errRedundantPorts
        }
        if !paths.anyEnabled { e[.paths] = Self.errPaths }
        return e
    }

    var isValid: Bool { fieldErrors().isEmpty }

    private static func addressError(_ text: String) -> String {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.isEmpty { return errAddress }
        // "host:bad" / "[v6]:bad" is a port problem; anything else is not an address.
        if t.hasPrefix("[") {
            if let close = t.firstIndex(of: "]"), t[t.index(after: close)...].hasPrefix(":") { return errPort }
        } else if t.filter({ $0 == ":" }).count == 1, !t.hasPrefix(":") {
            return errPort
        }
        return errAddress
    }
}

protocol DraftStore {
    func persist(_ draft: AppDraft) async throws
}

enum LinkPrompt: Equatable {
    case confirm(server: String, pinned: Bool, busy: Bool, error: String?)   // server = ServerAddressField.format(host, port)
    case rejected(String)
}

/// The SettingsViewModel contract (Android parity): immediate local edits,
/// serialized conflated latest-wins autosave of VALID drafts. Foundation +
/// concurrency only; TunnelController republishes `onChange` to SwiftUI.
@MainActor
final class SettingsCore {
    private(set) var draft = AppDraft()
    private(set) var fieldErrors: [AppDraft.Field: String] = [:]
    private(set) var saveError: String?
    private(set) var lastPersisted: AppDraft?
    /// Cached `draft.fieldErrors().isEmpty`, for per-render callers.
    var isValid: Bool { fieldErrors.isEmpty }
    /// False only while first-run setup is presented with no manager.
    var autosave = true
    var editable: () -> Bool = { true }
    var onChange: () -> Void = {}
    private(set) var linkPrompt: LinkPrompt?
    /// Bumped whenever the draft's server is replaced from outside the text fields (a link applied, or that apply
    /// rolled back): input typed under an older epoch is stale and must be discarded, and a shown key hidden.
    private(set) var inputEpoch = 0
    private(set) var isLoaded = false
    var parseLink: (String) -> LinkParse = { _ in .invalid }
    /// In memory only: never logged, shown in an error or stored.
    private var pendingLink: ConnectLink?

    private let store: DraftStore
    private var worker: Task<Void, Never>?
    private var loads = 0

    init(store: DraftStore) { self.store = store }

    func load(initial: AppDraft, persisted: Bool) {
        draft = initial
        lastPersisted = persisted ? initial : nil
        fieldErrors = initial.fieldErrors()
        saveError = nil
        isLoaded = true
        loads += 1
        onChange()
    }

    /// The commit boundary for text typed in a field: like `update`, but only when `inputAt`
    /// (the epoch the text was typed under) equals the LIVE `inputEpoch`.
    func update(inputAt: Int, _ transform: (inout AppDraft) -> Void) {
        guard inputAt == inputEpoch else { return }
        update(transform)
    }

    func offerLink(_ text: String) {
        guard linkPrompt == nil else { return }
        switch parseLink(text.trimmingCharacters(in: .whitespacesAndNewlines)) {
        case .invalid: linkPrompt = .rejected("This is not a valid mqvpn link")
        case .unusableKey: linkPrompt = .rejected("This link's access key can't be used in the app")
        case .ok(let l):
            pendingLink = l
            linkPrompt = .confirm(server: ServerAddressField.format(host: l.host, port: l.port),
                                  pinned: !l.pin.isEmpty, busy: false, error: nil)
        }
        onChange()
    }

    func confirmLink() async {
        guard let link = pendingLink, isLoaded,
              case .confirm(let server, let pinned, false, _)? = linkPrompt else { return }
        func show(busy: Bool, error: String?) {
            linkPrompt = .confirm(server: server, pinned: pinned, busy: busy, error: error)
            onChange()
        }
        guard editable() else { return show(busy: false, error: "Disconnect first") }
        let next = draft.withLink(link)
        let errors = next.fieldErrors()
        if !errors.isEmpty {
            let listed = [AppDraft.Field.address, .reorderPorts, .redundantPorts, .paths].compactMap { errors[$0] }
            let text = listed.first ?? errors.values.sorted().first ?? ""
            return show(busy: false, error: "Fix this in Settings first: " + text)
        }
        let before = draft
        let priorSaveError = saveError
        let loadsBefore = loads
        update { $0 = next }
        inputEpoch += 1
        show(busy: autosave, error: nil)
        var saved = true
        if autosave { saved = await flush() }
        if loads != loadsBefore {   // a reload replaced the draft mid-save: the link is not applied, nothing to put back
            inputEpoch += 1
            return show(busy: false, error: "Couldn't save the server. Try again.")
        }
        if !saved {
            // Put the pre-apply draft back: a failed save changes nothing.
            draft = before
            fieldErrors = before.fieldErrors()
            saveError = isPersisted(before) ? nil : priorSaveError   // never the store's text from this attempt
            inputEpoch += 1
            show(busy: false, error: "Couldn't save the server. Try again.")   // fixed text: the store's error stays unpublished
            // An earlier edit whose save had not finished lost its result to this attempt: save it again.
            if priorSaveError == nil, before.isValid, !isPersisted(before) { startWorker() }
            return
        }
        pendingLink = nil
        linkPrompt = nil
        onChange()
    }

    func dismissLink() {
        if case .confirm(_, _, true, _)? = linkPrompt { return }
        pendingLink = nil
        linkPrompt = nil
        onChange()
    }

    func update(_ transform: (inout AppDraft) -> Void) {
        guard editable() else { return }
        let before = draft
        var d = draft
        transform(&d)
        // Editing the ports text replaces a stored malformed list.
        if d.redundantPortsText != before.redundantPortsText { d.split.redundantPortsMalformed = false }
        draft = d
        fieldErrors = d.fieldErrors()
        onChange()
        if autosave && fieldErrors.isEmpty { startWorker() }
    }

    /// Explicit persist of the current valid draft (Finish Setup); leaves autosave
    /// on when it succeeds. Runs on the same worker as autosave, so persists never overlap
    /// and edits made mid-persist land before success.
    func commitFirst() async -> Bool {
        guard draft.isValid else { return false }
        let wasAutosave = autosave
        autosave = true
        let ok = await flush()
        if !ok { autosave = wasAutosave }
        onChange()
        return ok
    }

    /// True iff everything edited so far is persisted.
    func flush() async -> Bool {
        if autosave {
            if worker == nil { startWorker() }
            if let w = worker { await w.value }
        }
        return isPersisted(draft)
    }

    /// `==` on String ignores Unicode normalization, but the access key is sent as bytes.
    private func isPersisted(_ d: AppDraft) -> Bool {
        guard let p = lastPersisted else { return false }
        return p == d && p.authKey.utf8.elementsEqual(d.authKey.utf8)
    }

    private func startWorker() {
        guard worker == nil else { return }
        worker = Task { @MainActor [weak self] in
            await self?.drainLoop()
            self?.worker = nil
        }
    }

    private func drainLoop() async {
        while true {
            let d = draft
            guard d.isValid, !isPersisted(d) else { return }
            do {
                try await store.persist(d)
                lastPersisted = d; saveError = nil
            } catch {
                if case .confirm(_, _, true, _)? = linkPrompt {   // confirmLink reports it in fixed words
                    if draft == d { return }
                    continue
                }
                saveError = "Save failed: \(error.localizedDescription)"
                onChange()
                if draft == d { return }   // same draft would just fail again
                continue
            }
            onChange()
        }
    }
}
