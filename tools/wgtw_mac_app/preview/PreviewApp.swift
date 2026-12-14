// SPDX-License-Identifier: MIT
// The isolated preview application: the same ConnectionScreen.swift you open in
// Xcode Canvas, with fake state and fake actions.
//
// The window is a real floating glass panel here (Surface.window), so running
// this app shows the material over your desktop exactly as the shipping window
// would. Set WGTW_PREVIEW_SURFACE=canvas to render the Canvas ground instead.
import AppKit
import SwiftUI

@main
struct PrototypePreviewApp: App {
    init() {
        // A bare executable launched from the command line defaults to the
        // accessory policy, which means no Dock icon and no window. This preview
        // app is meant to look and behave like the real thing, so it activates as
        // a regular app and brings its window to the front once the scene exists.
        NSApplication.shared.setActivationPolicy(.regular)
        DispatchQueue.main.async {
            NSApp.activate(ignoringOtherApps: true)
            NSApp.windows.first?.makeKeyAndOrderFront(nil)
        }
        #if WGTW_UI_CAPTURE
        UICapture.install()
        #endif
        // Screenshot aid only: "light" or "dark" while reviewing both appearances.
        if let name = ProcessInfo.processInfo.environment["WGTW_PREVIEW_APPEARANCE"],
           let appearance = NSAppearance(named: name == "dark" ? .darkAqua : .aqua) {
            NSApplication.shared.appearance = appearance
        }
    }

    private static var surface: Surface {
        ProcessInfo.processInfo.environment["WGTW_PREVIEW_SURFACE"] == "canvas" ? .canvas : .window
    }

    private static var initialLink: Link {
        switch ProcessInfo.processInfo.environment["WGTW_PREVIEW_STATE"] {
        case "connecting": return .connecting(ready: 24, of: 60)
        case "connected": return .connected(hooks: 60)
        case "failure": return .failed("Relay allocation refused")
        default: return .disconnected
        }
    }

    var body: some Scene {
        Window("WGTW", id: "connection") {
            PreviewHarness(link: Self.initialLink, hooks: 60, surface: Self.surface)
        }
        // `.hiddenTitleBar` is Apple's own window style: it hides the title and the
        // titlebar backing so content extends under it, while keeping the system
        // traffic lights. That is the documented way to get a full-bleed window
        // without building custom window chrome.
        .windowStyle(.hiddenTitleBar)
        .windowResizability(.contentSize)
    }
}
