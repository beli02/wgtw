// SPDX-License-Identifier: MIT
// Backend adapter between the app's operator state and the approved
// ConnectionScreen (preview/ConnectionScreen.swift, compiled verbatim into
// this app and into the preview target). This file owns no visuals: it only
// translates TunnelState/profile data into the screen's display inputs, so
// the shipped window cannot drift from the approved preview.
import Foundation

extension TunnelState {
    /// Menu-bar headline; the same wording as the screen's Link.headline so
    /// the menu bar and the window never disagree.
    var menuTitle: String {
        switch self {
        case .idle: return "Not connected"
        case .connecting: return "Connecting…"
        case .connected: return "Connected"
        case .disconnecting: return "Disconnecting…"
        case .failed: return "Couldn’t connect"
        }
    }
}

enum ConnectionScreenAdapter {
    /// Projects backend state onto the screen's Link. Ready and target hook
    /// counts are shown as the controller reports them; the operator's
    /// failure reason is carried verbatim, with the helper-setup hint
    /// appended where the controller's record identifies a missing helper.
    static func link(state: TunnelState, readyHooks: Int, runningTarget: HookTarget?,
                     profileHookTarget: HookTarget?) -> Link {
        switch state {
        case .idle:
            return .disconnected
        case .connecting:
            return .connecting(ready: readyHooks,
                               of: runningTarget?.rawValue ?? profileHookTarget?.rawValue ?? 0)
        case .connected:
            return .connected(hooks: readyHooks)
        case .disconnecting:
            return .disconnecting
        case .failed(let reason):
            return .failed(failureDetail(reason))
        }
    }

    static func failureDetail(_ reason: String) -> String {
        reason.contains("administrator prompt")
            ? reason + " — run the helper installer once"
            : reason
    }
}
