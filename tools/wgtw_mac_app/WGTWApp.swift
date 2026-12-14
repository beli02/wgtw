// SPDX-License-Identifier: MIT
// WGTW Mac app (development): a dedicated window driving the native Mac
// operator in app mode. The window renders the approved `ConnectionScreen`
// (preview/ConnectionScreen.swift, compiled verbatim into this app) from
// backend state; profile and relay settings live in a native sheet. The app,
// the operator and the relay transport run as the logged-in user; privileged
// work goes through the admin-approved local launchd helper (one-time
// approval at install).
import SwiftUI

@main
struct WGTWApp: App {
    @State private var state: TunnelState = .idle
    @State private var controller: OperatorController?
    @State private var runningTarget: HookTarget?
    @State private var readyHooks = 0

    init() {
        #if WGTW_UI_CAPTURE
        UICapture.install()
        #endif
    }

    var body: some Scene {
        Window("WGTW", id: "connection") {
            ContentView(controller: $controller, state: $state, runningTarget: $runningTarget,
                        readyHooks: $readyHooks)
        }
        // The approved screen is a full-bleed glass panel under its own
        // traffic lights; hiddenTitleBar is the documented window style the
        // preview app uses, so the shipping window matches the captured
        // appearance exactly.
        .windowStyle(.hiddenTitleBar)
        .windowResizability(.contentSize)

        MenuBarExtra {
            ConnectionMenu(state: state)
        } label: {
            if let icon = Self.menuIcon {
                Image(nsImage: icon)
                    .accessibilityLabel("WGTW")
            } else {
                Label("WGTW", systemImage: "shield")
            }
        }
    }

    private static let menuIcon: NSImage? = {
        guard let url = Bundle.main.url(forResource: "MenuDragon", withExtension: "png"),
              let image = NSImage(contentsOf: url) else { return nil }
        image.size = NSSize(width: 19, height: 19)
        image.isTemplate = true
        return image
    }()
}

private struct ConnectionMenu: View {
    @Environment(\.openWindow) private var openWindow
    let state: TunnelState

    var body: some View {
        Text(state.menuTitle)
        Button("Open WGTW") {
            openWindow(id: "connection")
            if #available(macOS 14.0, *) { NSApp.activate() }
            else { NSApp.activate(ignoringOtherApps: true) }
        }
    }
}

/// Backend wiring only: owns the profile store and the operator controller,
/// and feeds the approved `ConnectionScreen` from them.
struct ContentView: View {
    @StateObject private var store = ProfileStore(libraryURL: ContentView.profileLibraryURL)
    @Binding var controller: OperatorController?
    @Binding var state: TunnelState
    @Binding var runningTarget: HookTarget?
    @Binding var readyHooks: Int
    @State private var showProfiles = false

    private static var profileLibraryURL: URL {
        if let path = Bundle.main.object(forInfoDictionaryKey: "WGTWProfileLibrary") as? String,
           path.hasPrefix("/") {
            return URL(fileURLWithPath: path)
        }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/WGTW/profiles.json")
    }

    var body: some View {
        ConnectionScreen(
            link: ConnectionScreenAdapter.link(state: state, readyHooks: readyHooks,
                                               runningTarget: runningTarget,
                                               profileHookTarget: selectedProfile?.hookTarget),
            profile: ProfileSummary(name: selectedProfile?.name ?? "No profile",
                                    relay: validation?.relaySummary ?? ""),
            hooks: selectedProfile?.hookTarget.rawValue ?? HookTarget.hooks30.rawValue,
            canConnect: canConnect,
            surface: .window,
            onConnect: connect,
            onDisconnect: { controller?.disconnect() },
            onSelectHooks: selectHookTarget,
            onOpenSettings: { showProfiles = true },
            onSelectProfile: { showProfiles = true })
            .sheet(isPresented: $showProfiles) {
                ProfilesSheet(store: store)
            }
    }

    private var selectedProfile: Profile? { store.selected() ?? store.all().first }
    private var validation: ProfileValidation? {
        selectedProfile.map { ProfileValidator.validate(operatorDirectory: $0.operatorDirectory) }
    }

    private var canConnect: Bool {
        guard let profile = selectedProfile else { return false }
        switch state {
        case .idle, .failed:
            return ProfileValidator.validate(operatorDirectory: profile.operatorDirectory).isValid
                && OperatorController.operatorBinaryFromSettings() != nil
        default:
            return false
        }
    }

    private func connect() {
        guard let profile = selectedProfile else { return }
        guard let binary = OperatorController.operatorBinaryFromSettings(),
              FileManager.default.fileExists(atPath: binary) else { return }
        let owner = controller ?? OperatorController(operatorBinary: binary)
        owner.onStateChange = { next in
            DispatchQueue.main.async {
                state = next
            }
        }
        owner.onProgress = {
            DispatchQueue.main.async {
                let snapshot = owner.snapshot()
                runningTarget = snapshot.runningTarget
                readyHooks = snapshot.readyHooks
            }
        }
        controller = owner
        guard owner.connect(operatorDirectory: profile.operatorDirectory,
                            hookTarget: profile.hookTarget,
                            directIPv4: profile.directIPv4 ?? []) != nil else { return }
        runningTarget = profile.hookTarget
    }

    /// Segmented hook choice: persisted on the selected profile; applies on
    /// the next connection. A failed save leaves the profile untouched, so
    /// the picker reverts to the stored target on the next render.
    private func selectHookTarget(_ rawValue: Int) {
        guard let profile = selectedProfile, let target = HookTarget(rawValue: rawValue) else { return }
        var updated = profile
        updated.hookTarget = target
        try? store.update(updated)
    }
}

/// Profile editing and relay settings in a native sheet: import through the
/// system file picker, the VK call link through the
/// protected config path, and the validation report with concrete gaps.
struct ProfilesSheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var store: ProfileStore

    @State private var selectedID: UUID?
    @State private var validation: ProfileValidation?
    @State private var callLinkDraft: String = ""
    @State private var callLinkNotice: String = ""
    @State private var importNotice: String = ""
    @State private var directDraft = ""
    @State private var directNotice = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("Profiles & Relay").font(.headline)
                Spacer()
                Button {
                    importProfile()
                } label: {
                    Label("Import Profile…", systemImage: "square.and.arrow.down")
                }
            }
            Picker("Profile", selection: $selectedID) {
                ForEach(store.all()) { profile in
                    Text(profile.name).tag(Optional(profile.id))
                }
            }
            .pickerStyle(.radioGroup)
            if let profile = editing {
                callLinkSection
                VStack(alignment: .leading, spacing: 4) {
                    Text("Direct IPv4 destinations").font(.subheadline.weight(.medium))
                    TextField("IPv4 addresses or CIDRs, separated by commas", text: $directDraft)
                        .textFieldStyle(.roundedBorder)
                    HStack {
                        Button("Save Direct Routes") { saveDirectIPv4(for: profile) }
                        Text(directNotice.isEmpty ? "All traffic to these destinations bypasses WGTW. Applies on reconnect." : directNotice)
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
                validationSection
            } else {
                Text("Import a WGTW operator profile directory to begin.")
                    .foregroundStyle(.secondary)
            }
            if !importNotice.isEmpty {
                Text(importNotice).font(.footnote).foregroundStyle(.orange)
            }
            HStack {
                Spacer()
                Button("Done") {
                    do {
                        if let selectedID { try store.select(id: selectedID) }
                        dismiss()
                    } catch {
                        importNotice = "Could not save the selected profile."
                    }
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 540)
        .onAppear {
            if selectedID == nil { selectedID = store.selected()?.id ?? store.all().first?.id }
            refreshEditingState()
        }
        .onChange(of: selectedID) { _ in refreshEditingState() }
    }

    @ViewBuilder private var callLinkSection: some View {
        if let profile = editing, let validation = validation, validation.usesCallLink {
            VStack(alignment: .leading, spacing: 4) {
                Text("VK or WorkSpace call link")
                    .font(.subheadline.weight(.medium))
                SecureField("Paste the call invite", text: $callLinkDraft)
                    .textFieldStyle(.roundedBorder)
                HStack {
                    Button("Save Link") { saveCallLink(profile: profile) }
                        .disabled(callLinkDraft.isEmpty)
                    if !callLinkNotice.isEmpty {
                        Text(callLinkNotice).font(.footnote).foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    @ViewBuilder private var validationSection: some View {
        if let validation = validation {
            if validation.isValid {
                Label("Profile complete", systemImage: "checkmark.seal")
                    .foregroundStyle(.green)
            } else {
                VStack(alignment: .leading, spacing: 3) {
                    Label("Connect is disabled until these are resolved:", systemImage: "list.bullet.rectangle")
                        .font(.subheadline.weight(.medium))
                    ForEach(validation.issues, id: \.self) { issue in
                        Text("• \(issue.field): \(issue.detail)")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            if let relay = validation.relaySummary {
                Text("Relay: \(relay)").font(.footnote).foregroundStyle(.secondary)
            }
        }
    }

    private var editing: Profile? {
        store.all().first { $0.id == selectedID } ?? store.selected()
    }

    private func refreshEditingState() {
        callLinkNotice = ""
        guard let profile = editing else { validation = nil; return }
        directDraft = (profile.directIPv4 ?? []).joined(separator: ", ")
        directNotice = ""
        validation = ProfileValidator.validate(operatorDirectory: profile.operatorDirectory)
        callLinkDraft = ""
    }

    private func saveDirectIPv4(for profile: Profile) {
        do {
            var updated = profile
            updated.directIPv4 = try DirectIPv4Settings.parse(directDraft)
            do { try store.update(updated) }
            catch {
                directNotice = "Could not save direct routes."
                return
            }
            directDraft = (updated.directIPv4 ?? []).joined(separator: ", ")
            directNotice = "Saved for the next connection."
        } catch {
            directNotice = "Enter up to 16 IPv4 addresses or canonical networks. Default routes are unavailable."
        }
    }

    private func saveCallLink(profile: Profile) {
        do {
            _ = try CallLinkStore.save(operatorDirectory: profile.operatorDirectory,
                                       link: callLinkDraft)
            validation = ProfileValidator.validate(operatorDirectory: profile.operatorDirectory)
            callLinkDraft = ""
            callLinkNotice = "Saved to the protected call-link file."
        } catch {
            callLinkNotice = (error as NSError).localizedDescription
        }
    }

    private func importProfile() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.message = "Choose the WGTW operator directory (it contains client/client.cfg and client/wireguard.json)"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let directory = url.path
        let result = ProfileValidator.validate(operatorDirectory: directory)
        let name = URL(fileURLWithPath: directory).lastPathComponent
        let profile = Profile(name: name, operatorDirectory: directory, hookTarget: .hooks30)
        do {
            selectedID = try store.add(profile)
        } catch {
            importNotice = "Could not save the imported profile."
            return
        }
        refreshEditingState()
        importNotice = result.isValid
            ? "Imported “\(name)”."
            : "Imported “\(name)” — \(result.issues.count) issue(s) to resolve before Connect."
    }
}

extension OperatorController {
    /// One-time local setup value recorded by the acceptance runbook.
    static func operatorBinaryFromSettings() -> String? {
        if let bundled = Bundle.main.url(forAuxiliaryExecutable: "wgtw_mac_operator") {
            return bundled.path
        }
        let path = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/WGTW/operator-binary")
        let value = (try? String(contentsOf: path, encoding: .utf8))?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return value?.isEmpty == false ? value : nil
    }
}
