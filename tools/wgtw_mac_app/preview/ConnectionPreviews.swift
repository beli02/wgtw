// SPDX-License-Identifier: MIT
// Named previews for the prototype screen. Every action is fake.
//
// Open WGTWPreview.xcodeproj, select the WGTWPreview scheme, then open this file
// and press ⌥⌘↩ (Canvas). Each preview is given an explicit size so the Canvas
// never has to guess a layout.
import SwiftUI

#Preview("Not connected") {
    PreviewHarness(link: .disconnected)
}

#Preview("Connecting · 20 of 40 hooks") {
    PreviewHarness(link: .connecting(ready: 20, of: 40), hooks: 40)
}

#Preview("Connected · 60 of 60 hooks") {
    PreviewHarness(link: .connected(hooks: 60), hooks: 60)
}

#Preview("Couldn't connect") {
    PreviewHarness(link: .failed("Relay allocation refused"), hooks: 40)
}

#Preview("Dark") {
    PreviewHarness(link: .connected(hooks: 60), hooks: 60)
        .preferredColorScheme(.dark)
}
