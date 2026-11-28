// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

import SwiftUI

/// Confirmation card for an imported connection link, over a dimmed background that swallows taps.
/// Never shows the access key.
struct LinkPromptCard: View {
    @Environment(\.mq) private var mq
    let prompt: LinkPrompt
    /// The server now in the draft (HOST:PORT), nil when there is none.
    let current: String?
    let canApply: Bool
    let onConfirm: () -> Void
    let onCancel: () -> Void

    private static let disconnectFirst = "Disconnect first"

    var body: some View {
        ZStack {
            Color.black.opacity(0.45).ignoresSafeArea().contentShape(Rectangle()).onTapGesture {}
            MqCard {
                VStack(alignment: .leading, spacing: 12) { content }
            }
            .padding(.horizontal, 24)
            .accessibilityAddTraits(.isModal)
        }
    }

    @ViewBuilder private var content: some View {
        switch prompt {
        case .confirm(let server, let pinned, let busy, let error):
            Text("Add this server?").mqFont(17, .bold).foregroundColor(mq.text)
                .accessibilityAddTraits(.isHeader)
            row("Server", server)
            row("Security", pinned ? "Server key pinned" : "Verified by certificate")
            if let current {
                Text("This replaces your current server (\(current)).").mqFont(12).foregroundColor(mq.t2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if !canApply { Text(Self.disconnectFirst).mqFont(12).foregroundColor(mq.red) }
            if let error, error != Self.disconnectFirst {
                Text(error).mqFont(12).foregroundColor(mq.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack(spacing: 10) {
                SecondaryButton("Cancel", action: onCancel).disabled(busy)
                PrimaryButton("Use server", action: onConfirm).disabled(!canApply || busy)
            }
        case .rejected(let message):
            Text(message).mqFont(14).foregroundColor(mq.text).fixedSize(horizontal: false, vertical: true)
            PrimaryButton("OK", action: onCancel)
        }
    }

    private func row(_ title: String, _ value: String) -> some View {
        HStack {
            Text(title).mqFont(13).foregroundColor(mq.t2)
            Spacer(minLength: 12)
            Text(value).mqFont(13).foregroundColor(mq.text).multilineTextAlignment(.trailing)
        }
    }
}

/// Shows the card whenever the prompt is set and settings are loaded. Applied on both the tab shell
/// and the setup cover content: the one under the cover is hidden by it.
@MainActor struct LinkPromptHost: ViewModifier {
    @ObservedObject var controller: TunnelController

    private var loaded: Bool { controller.state == .absent || controller.state == .loaded }

    @ViewBuilder func body(content: Content) -> some View {
        let settings = controller.settings
        content.overlay {
            if loaded, let prompt = settings.linkPrompt {
                LinkPromptCard(
                    prompt: prompt,
                    current: settings.draft.server.map { ServerAddressField.format(host: $0.host, port: $0.port) },
                    canApply: controller.canEditSettings,
                    onConfirm: { Task { await settings.confirmLink() } },
                    onCancel: { settings.dismissLink() })
                .onAppear { endEditing() }
            }
        }
    }
}

extension View {
    @MainActor func linkPromptHost(_ controller: TunnelController) -> some View {
        modifier(LinkPromptHost(controller: controller))
    }
}
