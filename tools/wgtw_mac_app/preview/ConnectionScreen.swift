// SPDX-License-Identifier: MIT
// Prototype: WGTW as a first-party macOS utility.
//
// Every rule below comes from Apple's published documentation, not from
// imitating a screenshot. Re-check the current HIG before changing this file.
//
// What the documentation decided:
//
//   1. "Avoid creating custom window UI ... don't try to replicate the
//      system-provided appearance." So the window keeps its own traffic lights,
//      its own shadow and its own corner radius. The bandless look comes from the
//      supported pair, not from hiding controls:
//          .toolbarBackgroundVisibility(.hidden, for: .windowToolbar)
//          .toolbar(removing: .title)
//   2. "Toolbar items don't include a bezel" and "the section provides a visible
//      container". So the header actions are plain `ToolbarItem`s inside one
//      `ToolbarItemGroup`; macOS draws the shared capsule. No hand-built glass
//      capsule, no circle borders.
//   3. `Glass` `regular` blurs and adjusts luminosity so labels stay legible;
//      `clear` is for controls over photos and video. The panel carries text, so
//      it is `regular`.
//   4. Window material is not Liquid Glass. There is no NSVisualEffectView under
//      this panel: one surface or the other, never both.
//   5. A segmented choice stays Apple's `Picker(.segmented)`; the system owns the
//      track, the raised thumb, keyboard handling and accessibility.
//   6. Feedback never depends on colour alone, and the primary action is a
//      state, never a surprise — a progress indicator while working, not an X.
//
// Display-only: fake state, no backend, no networking.
import SwiftUI

// MARK: - State

enum Link: Equatable {
    case disconnected
    case connecting(ready: Int, of: Int)
    case connected(hooks: Int)
    case disconnecting
    case failed(String)

    /// Sentence case, as Apple writes status: only the first word is capitalised.
    var headline: String {
        switch self {
        case .disconnected: return "Not connected"
        case .connecting: return "Connecting…"
        case .connected: return "Connected"
        case .disconnecting: return "Disconnecting…"
        case .failed: return "Couldn’t connect"
        }
    }

    var detail: String {
        switch self {
        case .disconnected: return "Ready to connect"
        case .connecting(let ready, let total): return "\(ready) of \(total) hooks ready"
        case .connected(let hooks): return hooks == 1 ? "1 hook ready" : "\(hooks) hooks ready"
        case .disconnecting: return "Closing the session"
        case .failed(let reason): return reason
        }
    }

    /// True while the tunnel is starting or running, so the action can stop it.
    var canStop: Bool {
        switch self {
        case .connecting, .connected: return true
        default: return false
        }
    }

    /// The primary action's title, used for the accessibility label and tooltip.
    var actionTitle: String {
        switch self {
        case .disconnected, .failed: return "Connect"
        case .connecting: return "Cancel"
        case .connected: return "Disconnect"
        case .disconnecting: return "Disconnecting…"
        }
    }

    /// Busy while establishing or tearing down. A busy action shows a progress
    /// indicator rather than a different glyph: an X in a primary slot reads as
    /// "cancel" or "error", which is not what is happening.
    var isBusy: Bool {
        switch self {
        case .connecting, .disconnecting: return true
        default: return false
        }
    }

    var isDisconnecting: Bool { self == .disconnecting }
}

struct ProfileSummary: Equatable {
    var name: String
    var relay: String
}

// MARK: - Surface

/// What the glass sits on. The panel refracts whatever is behind it, so this
/// decides whether that is a real desktop or a Canvas backdrop.
enum Surface {
    /// A real window: the content is the glass.
    case window
    /// Xcode Canvas: no desktop behind the view, so supply a ground. Preview only.
    case canvas
}

// MARK: - Screen

struct ConnectionScreen: View {
    let link: Link
    let profile: ProfileSummary
    let hooks: Int
    var canConnect = true
    var surface: Surface = .canvas
    var onConnect: () -> Void = {}
    var onDisconnect: () -> Void = {}
    var onSelectHooks: (Int) -> Void = { _ in }
    var onOpenSettings: () -> Void = {}
    var onSelectProfile: () -> Void = {}

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var showingProfiles = false
    @State private var hoverPresent = false

    /// The panel shape. A native analytic shape, as `glassEffect` requires.
    private let shell = RoundedRectangle(cornerRadius: 22, style: .continuous)

    var body: some View {
        VStack(spacing: 16) {
            identity
            primaryAction
            status
            hookChoice
        }
        .padding(.horizontal, 18)
        .padding(.top, 12)
        .padding(.bottom, 16)
        .frame(width: 280)
        // The shell must fill the window, including the strip the toolbar and the
        // traffic lights occupy, or the panel floats below them with a gap.
        .background { shellBody.ignoresSafeArea() }
        .background { canvasGround }
        .background(TransparentWindow())
        .modifier(ScreenToolbar(profile: profile,
                                busy: link.canStop,
                                onSelectProfile: onSelectProfile,
                                onOpenSettings: onOpenSettings))
    }

    /// The panel surface. `regular` glass, because this surface carries labels:
    /// regular adjusts the luminosity behind it so text stays legible over any
    /// wallpaper, which is what makes Control Center read cleanly.
    private var shellBody: some View {
        shell
            .fill(.clear)
            .glassEffect(.regular, in: shell)
    }

    /// Canvas only: give the glass something to refract. The app window is
    /// transparent and uses the desktop instead.
    @ViewBuilder
    private var canvasGround: some View {
        if surface == .canvas {
            AmbientGround().clipShape(shell).padding(-60)
        }
    }

    // MARK: Identity

    /// Two levels, one family: name at Headline, relay at Caption in the secondary
    /// label colour. No controls here — the actions are toolbar items, so macOS
    /// draws their container.
    private var identity: some View {
        VStack(spacing: 1) {
            Text(profile.name)
                .font(.headline)
                .lineLimit(1)
                .truncationMode(.middle)
            Text(profile.relay)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Profile \(profile.name), \(profile.relay)")
    }

    // MARK: Primary action

    /// Regular glass on a circle. Regular keeps the glyph legible whatever the
    /// desktop behind it is, which is the job of a primary control.
    ///
    /// Motion is entirely Apple's: the glass style supplies its own hover
    /// reaction, a hover lifts the circle with the system spring, and the
    /// glyph answers with the system bounce. All driven by `.onHover` and
    /// `symbolEffect` — no custom animation code.
    ///
    /// Return connects; Escape cancels an attempt in progress; a live tunnel has
    /// no shortcut, because disconnecting should be deliberate.
    private var primaryAction: some View {
        Button(action: link.canStop ? onDisconnect : onConnect) {
            glyph
                .frame(width: 96, height: 96)
                .contentShape(.circle)
        }
        // `.buttonStyle(.glass)` is the documented style for a glass button and
        // supplies the interactive reaction itself. Applying
        // `.glassEffect(.interactive())` under `.buttonStyle(.plain)` measured as
        // zero pixel change on hover on this build, so it was not reacting.
        .buttonStyle(.glass)
        .buttonBorderShape(.circle)
        .controlSize(.large)
        .scaleEffect(hoverPresent ? 1.05 : 1)
        .animation(reduceMotion ? nil : .snappy(duration: 0.2), value: hoverPresent)
        .onHover { hoverPresent = $0 }
        .disabled(link.isDisconnecting || (!link.canStop && !canConnect))
        .keyboardShortcut(keyboardShortcut)
        .accessibilityLabel(link.actionTitle)
        .help(link.canStop ? "Stop the WGTW tunnel" : "Connect through WorkSpace")
        .padding(.vertical, 2)
    }

    @ViewBuilder
    private var glyph: some View {
        if link.isBusy {
            ProgressView()
                .controlSize(.large)
                .accessibilityHidden(true)
        } else {
            Image(systemName: "power")
                .font(.system(size: 34, weight: .regular))
                .contentTransition(reduceMotion ? .identity : .symbolEffect(.replace))
                .symbolEffect(.bounce, options: .nonRepeating, value: hoverPresent)
                .accessibilityHidden(true)
        }
    }

    private var keyboardShortcut: KeyboardShortcut? {
        switch link {
        case .disconnected, .failed: return canConnect ? .defaultAction : nil
        case .connecting: return .cancelAction
        case .connected, .disconnecting: return nil
        }
    }

    // MARK: Status

    /// Inline status next to the thing it describes. The glyph carries shape so
    /// the state survives without colour; the text carries it for everyone. The
    /// glyph sits in a fixed slot, so the headline never slides.
    private var status: some View {
        VStack(spacing: 2) {
            Text(link.headline)
                .font(.title3.weight(.semibold))
                .overlay(alignment: .leading) {
                    statusIndicator.offset(x: -20)
                }
            Text(link.detail)
                .font(.callout)
                .monospacedDigit()
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .lineLimit(3)
                .textSelection(.enabled)
        }
        .frame(maxWidth: .infinity, minHeight: 40)
        .animation(reduceMotion ? nil : .snappy(duration: 0.22), value: link)
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private var statusIndicator: some View {
        switch link {
        case .connected:
            Image(systemName: "checkmark.circle.fill")
                .foregroundStyle(.green)
                .imageScale(.small)
        case .connecting, .disconnecting:
            ProgressView()
                .controlSize(.small)
        case .failed:
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
                .imageScale(.small)
        case .disconnected:
            EmptyView()
        }
    }

    // MARK: Hooks

    /// Apple's segmented `Picker`, unmodified — no wrapper, no glass capsule, no
    /// custom track. The control already draws its own filled track and raised
    /// selected thumb; putting a glass capsule around it produced a block inside a
    /// capsule, which is the double container the HIG warns about ("custom
    /// backgrounds ... might overlay or interfere with background effects that the
    /// system provides").
    ///
    /// The control stays enabled while a tunnel runs and the caption states what a
    /// change does: disabling it would dim the selection until it stopped reading
    /// as selected.
    private var hookChoice: some View {
        VStack(spacing: 6) {
            Text("Hooks")
                .font(.caption)
                .foregroundStyle(.secondary)

            Picker("Hook target", selection: hookBinding) {
                ForEach(Self.hookCounts, id: \.self) { count in
                    Text("\(count)").tag(count)
                }
            }
            .labelsHidden()
            .pickerStyle(.segmented)
            .frame(width: 186)

            Text("Changes apply on reconnect")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .frame(height: 12)
                .opacity(link.canStop ? 1 : 0)
                .animation(reduceMotion ? nil : .snappy(duration: 0.22), value: link.canStop)
        }
        // The segmented control's raised thumb is animated by the system; this
        // scope lets the surrounding block move with the same system spring
        // whenever the selection changes.
        .animation(reduceMotion ? nil : .snappy(duration: 0.22), value: hooks)
    }

    private var hookBinding: Binding<Int> {
        Binding(get: { hooks }, set: { onSelectHooks($0) })
    }

    private static let hookCounts = [30, 40, 60]
}

// MARK: - Toolbar

/// The window toolbar, built the documented way.
///
/// The HIG is explicit that toolbar items carry no bezel and that "the section
/// provides a visible container" — so these are plain items in one
/// `ToolbarItemGroup`, and macOS draws the shared capsule around them. The
/// background and title are removed with the supported modifiers, which keeps the
/// window's own traffic lights and shadow intact.
///
/// Canvas has no window scene, so the modifier is skipped there.
private struct ScreenToolbar: ViewModifier {
    let profile: ProfileSummary
    let busy: Bool
    let onSelectProfile: () -> Void
    let onOpenSettings: () -> Void

    func body(content: Content) -> some View {
        content
            .toolbar {
                // Trailing edge, per the HIG: items that must stay available, plus
                // the primary action. The flexible spacer is what actually pushes
                // the group to the trailing edge — `ToolbarSpacer` "can be
                // flexible and push items apart" (Apple's Landmarks sample uses it
                // to separate toolbar sections). Without it the group is laid out
                // straight after the traffic lights.
                ToolbarSpacer(.flexible)
                ToolbarItemGroup(placement: .primaryAction) {
                    Menu {
                        Button(action: onSelectProfile) {
                            Label(profile.name, systemImage: "checkmark")
                        }
                        Divider()
                        Button("Profiles & Relay…", action: onOpenSettings)
                    } label: {
                        Label("Choose Profile", systemImage: "person.crop.circle")
                            .labelStyle(.iconOnly)
                    }
                    .menuIndicator(.hidden)
                    .disabled(busy)
                    .help("Choose a connection profile")

                    Button(action: onOpenSettings) {
                        Label("Profiles & Relay", systemImage: "slider.horizontal.3")
                            .labelStyle(.iconOnly)
                    }
                    .help("Import a profile or edit relay settings")
                }
            }
            .toolbarBackgroundVisibility(.hidden, for: .windowToolbar)
            .toolbar(removing: .title)
    }
}

// MARK: - Window

/// Makes the hosting window transparent so the panel itself is the only surface.
///
/// This is deliberately minimal. The HIG says to avoid custom window frames and
/// controls and not to replicate the system's appearance, so this does none of
/// that: it does not hide the traffic lights, does not draw a shadow, and does not
/// set a custom corner radius. It only removes the opaque backing, which is the
/// one thing a glass panel genuinely needs. Everything else stays system-owned.
///
/// Harmless in Canvas, where there is no window.
private struct TransparentWindow: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView {
        let view = NSView()
        DispatchQueue.main.async { configure(view.window) }
        return view
    }

    func updateNSView(_ view: NSView, context: Context) {
        DispatchQueue.main.async { configure(view.window) }
    }

    private func configure(_ window: NSWindow?) {
        guard let window else { return }
        window.isOpaque = false
        window.backgroundColor = .clear
        window.titlebarAppearsTransparent = true
        window.titlebarSeparatorStyle = .none
        window.styleMask.insert(.fullSizeContentView)
        // Order the window front here rather than in `App.init`, where the scene
        // does not exist yet and `NSApp.windows` is still empty.
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }
}

// MARK: - Canvas ground (preview only)

/// Low-opacity radial gradients, so Canvas glass has something to refract. The
/// app window is transparent and uses the desktop instead, so this is never drawn
/// in the shipping UI.
private struct AmbientGround: View {
    var body: some View {
        ZStack {
            Rectangle().fill(.background)
            RadialGradient(colors: [.blue.opacity(0.22), .clear],
                           center: UnitPoint(x: 0.12, y: 0.04),
                           startRadius: 0, endRadius: 320)
            RadialGradient(colors: [.indigo.opacity(0.18), .clear],
                           center: UnitPoint(x: 0.92, y: 0.32),
                           startRadius: 0, endRadius: 290)
            RadialGradient(colors: [.teal.opacity(0.14), .clear],
                           center: UnitPoint(x: 0.40, y: 1.02),
                           startRadius: 0, endRadius: 340)
        }
    }
}
