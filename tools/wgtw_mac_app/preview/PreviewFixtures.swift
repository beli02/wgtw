// SPDX-License-Identifier: MIT
// Preview harness for the prototype. Fake actions only: nothing connects.
//
// The transitions are fake but the shapes are the real ones, so the preview app
// shows every state the screen can be in (and the status crossfade) without a
// backend. `surface` decides what the glass has behind it: a real translucent
// window in the app, an ambient ground in Canvas.
import SwiftUI

struct PreviewHarness: View {
    @State private var link: Link
    @State private var hooks: Int
    @State private var transition: Task<Void, Never>?

    private let profile = ProfileSummary(name: "WorkSpace", relay: "Relay · wgtw.example")
    private let surface: Surface

    init(link: Link = .disconnected, hooks: Int = 60, surface: Surface = .canvas) {
        _link = State(initialValue: link)
        _hooks = State(initialValue: hooks)
        self.surface = surface
    }

    var body: some View {
        ConnectionScreen(
            link: link,
            profile: profile,
            hooks: hooks,
            surface: surface,
            onConnect: connect,
            onDisconnect: disconnect,
            onSelectHooks: { hooks = $0 })
    }
    private func connect() {
        transition?.cancel()
        link = .connecting(ready: hooks / 2, of: hooks)
        transition = Task {
            try? await Task.sleep(for: .milliseconds(1200))
            guard !Task.isCancelled else { return }
            link = .connected(hooks: hooks)
        }
    }

    private func disconnect() {
        transition?.cancel()
        link = .disconnecting
        transition = Task {
            try? await Task.sleep(for: .milliseconds(600))
            guard !Task.isCancelled else { return }
            link = .disconnected
        }
    }
}
