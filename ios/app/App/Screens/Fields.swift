// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

import SwiftUI
import UIKit

/// Text field that commits to the draft on focus loss / submit / disappear only, never per
/// keystroke (no autosave churn, no consent prompt from half-typed input).
struct CommitField: View {
    @Environment(\.mq) private var mq
    let label: String
    var placeholder = ""
    let value: String
    /// The form's `inputEpoch`: a bump (link applied) replaces the text and drops input typed before it.
    let epoch: Int
    var enabled = true
    var secure = false
    var keyboard: UIKeyboardType = .default
    /// Every keystroke, for a caller that must read the text before focus loss commits it.
    var onType: ((String) -> Void)? = nil
    /// Receives the text and the epoch it was typed under.
    let commit: (String, Int) -> Void
    @State private var text = ""
    @State private var seenEpoch = 0
    @FocusState private var focused: Bool

    var body: some View {
        Group {
            if secure { SecureField(placeholder, text: $text) } else { TextField(placeholder, text: $text) }
        }
        .focused($focused).accessibilityLabel(label)
        .mqFont(14).foregroundColor(mq.text)
        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(keyboard)
        .disabled(!enabled).opacity(enabled ? 1 : 0.5)
        .submitLabel(.done)
        .onSubmit(flush)
        .onChange(of: focused) { f in if !f { flush() } }
        .onChange(of: text) { onType?($0) }
        .onChange(of: value) { v in if !focused { text = v } }
        .onChange(of: epoch) { e in text = value; seenEpoch = e }
        .onAppear { text = value; seenEpoch = epoch }
        .onDisappear(perform: flush)
    }

    private func flush() { if text != value { commit(text, seenEpoch) } }
}

/// Replaces the self-signed toggle while a link's server-key pin is set.
struct PinnedServerRow: View {
    @Environment(\.mq) private var mq
    let editable: Bool
    let onRemove: () -> Void
    var body: some View {
        HStack(spacing: 12) {
            Text("Server key pinned").mqFont(13).foregroundColor(mq.text)
            Spacer(minLength: 0)
            Button(action: onRemove) { Text("Remove").mqFont(13).foregroundColor(mq.accent.opacity(editable ? 1 : 0.4)) }
                .buttonStyle(.plain).disabled(!editable)
        }.padding(.vertical, 11)
    }
}

/// Labelled box around a field with an optional caption / error line below.
struct FieldBox<Field: View>: View {
    @Environment(\.mq) private var mq
    let label: String
    var note: String? = nil
    var noteIsError = false
    var trailing: AnyView? = nil
    let field: Field
    init(label: String, note: String? = nil, noteIsError: Bool = false, trailing: AnyView? = nil,
         @ViewBuilder field: () -> Field) {
        self.label = label; self.note = note; self.noteIsError = noteIsError
        self.trailing = trailing; self.field = field()
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).mqFont(11).foregroundColor(mq.t2)
            HStack { field; if let trailing { trailing } }
                .padding(.horizontal, 10).padding(.vertical, 9)
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(noteIsError ? mq.red : mq.fill2, lineWidth: 1))
            if let note {
                Text(note).mqFont(11).foregroundColor(noteIsError ? mq.red : mq.t2)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

/// Show / Hide button for secret fields.
struct ShowHide: View {
    @Environment(\.mq) private var mq
    @Binding var shown: Bool
    var body: some View {
        Button { shown.toggle() } label: {
            Text(shown ? "Hide" : "Show").mqFont(12).foregroundColor(mq.accent)
        }.buttonStyle(.plain)
    }
}

/// What a settings form reads, and its one way to edit: a value built per
/// render by the tab container, so forms take no controller and preview with a
/// plain draft.
struct SettingsForm {
    var draft: AppDraft
    var errors: [AppDraft.Field: String] = [:]
    var saveError: String?
    var editable = true
    /// Bumped when a link replaces the server; text typed under an older value is stale.
    var inputEpoch = 0
    /// Applies one edit through SettingsCore's autosaving single writer.
    var update: ((inout AppDraft) -> Void) -> Void
    var updateAtEpoch: (Int, (inout AppDraft) -> Void) -> Void

    @MainActor init(_ core: SettingsCore, editable: Bool) {
        draft = core.draft; errors = core.fieldErrors; saveError = core.saveError
        self.editable = editable; inputEpoch = core.inputEpoch
        update = { core.update($0) }
        updateAtEpoch = { core.update(inputAt: $0, $1) }
    }

    init(draft: AppDraft, errors: [AppDraft.Field: String] = [:], saveError: String? = nil, editable: Bool = true,
         inputEpoch: Int = 0, update: @escaping ((inout AppDraft) -> Void) -> Void = { _ in },
         updateAtEpoch: @escaping (Int, (inout AppDraft) -> Void) -> Void = { _, _ in }) {
        self.draft = draft; self.errors = errors; self.saveError = saveError
        self.editable = editable; self.inputEpoch = inputEpoch
        self.update = update; self.updateAtEpoch = updateAtEpoch
    }

    /// An edit from text typed under `inputAt`; the core drops it when that epoch is no longer live.
    func update(inputAt: Int, _ transform: (inout AppDraft) -> Void) { updateAtEpoch(inputAt, transform) }

    /// Two-way binding into one draft field.
    func binding<T>(_ kp: WritableKeyPath<AppDraft, T>) -> Binding<T> {
        let current = draft[keyPath: kp]
        let update: ((inout AppDraft) -> Void) -> Void = self.update
        return Binding(get: { current }, set: { v in update { $0[keyPath: kp] = v } })
    }
}

/// Resign the first responder: dismisses the keyboard; the focus-loss commit lands on a later update.
func endEditing() {
    UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
}

/// Grouped number with thousands separators (Android "%,d").
private let intFormatter: NumberFormatter = {
    let f = NumberFormatter(); f.numberStyle = .decimal; f.locale = Locale(identifier: "en_US")
    return f
}()
func fmtInt<T: BinaryInteger>(_ v: T) -> String {
    intFormatter.string(from: NSNumber(value: Int64(v))) ?? "\(v)"
}
