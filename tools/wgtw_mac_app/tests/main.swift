// SPDX-License-Identifier: MIT
// Batch 3 local tests: profile import/validation, persistence, the VK call
// link through the protected config path, hook-target arguments reaching the
// operator, partial readiness, reconnect with a changed target, startup
// failure, and disconnect — all against the fake operator backend.
import Combine
import Foundation

var failures = 0
func expect(_ condition: Bool, _ label: String) {
    if !condition {
        print("FAIL: \(label)")
        failures += 1
    }
}

@discardableResult
func waitFor(_ predicate: () -> Bool, _ seconds: TimeInterval, _ label: String) -> Bool {
    let deadline = Date().addingTimeInterval(seconds)
    while Date() < deadline {
        if predicate() { return true }
        usleep(20_000)
    }
    print("FAIL: deadline exceeded: \(label)")
    failures += 1
    return false
}

let fake = CommandLine.arguments[1]

// ---------- Fixture: a valid operator directory ----------
let work = FileManager.default.temporaryDirectory
    .appendingPathComponent("wgtw-batch3-\(UUID().uuidString)").path
try? FileManager.default.createDirectory(atPath: work, withIntermediateDirectories: true)

func writeFile(_ path: String, _ content: String, mode: Int) {
    FileManager.default.createFile(atPath: path, contents: content.data(using: .utf8),
                                   attributes: [.posixPermissions: mode])
}

func makeOperatorDir(_ tag: String, dropKeys: [String] = [], looseConfig: Bool = false,
                     includeRelayFirst: Bool = false, dropWireguard: Bool = false,
                     dropBinaries: Bool = false) -> String {
    let dir = (work as NSString).appendingPathComponent("op-\(tag)")
    let client = (dir as NSString).appendingPathComponent("client")
    try? FileManager.default.createDirectory(atPath: client, withIntermediateDirectories: true)
    var config = ["cert_pem_path=/tmp/cert.pem", "key_pem_path=/tmp/key.pem",
                  "peer_fingerprint=\(String(repeating: "ab", count: 32))",
                  "local_bind_port=39203", "wg_peer_port=39201",
                  "turn_host=127.0.0.1", "turn_port=42434",
                  "turn_username=fixture", "turn_password=synthetic",
                  "allocate_lifetime=3600",
                  "server_media_address=127.0.0.1", "server_media_port=56671"]
    for drop in dropKeys { config.removeAll { $0.hasPrefix(drop + "=") } }
    if includeRelayFirst { config.append("relay_first=on") }
    let configText = config.joined(separator: "\n") + "\n"
    writeFile((client as NSString).appendingPathComponent("client.cfg"), configText,
              mode: looseConfig ? 0o644 : 0o600)
    if !dropWireguard {
        let wireguard = #"{"peer_ip":"1.205.200.7","endpoint_port":42440,"listen_port":42421,"private_key_file":"/private/tmp/synthetic.key"}"#
        writeFile((client as NSString).appendingPathComponent("wireguard.json"), wireguard, mode: 0o600)
    }
    if !dropBinaries {
        for binary in ["wgtw_runtime", "wgtw-wireguard", "wgtw_shared_runtime"] {
            let path = (client as NSString).appendingPathComponent(binary)
            writeFile(path, "#!/bin/sh\nexit 0\n", mode: 0o755)
        }
    }
    return dir
}

// ---------- Record mapping and readiness counting ----------
do {
    var state = TunnelState.connecting
    state = OperatorController.state(forRecord: "Mac interface active. Checking the tunnel.", previous: state)
    expect(state == .connecting, "interface alone is not verified")
    state = OperatorController.state(forRecord: "Public IPv4 exit verified: VPS IP matches.", previous: state)
    expect(state == .connected, "verified egress connects")
    state = OperatorController.state(forRecord: "Connection stopped: relay allocation refused", previous: state)
    expect(state == .failed("relay allocation refused"), "failure anchor carries the reason")
    let records = "startup stage=client_relay_ready elapsed_ms=20\n" +
        "startup stage=client_media_ready elapsed_ms=25\n" +
        "startup stage=client2_media_ready elapsed_ms=30\n" +
        "startup stage=client3_media_ready elapsed_ms=35\n"
    expect(OperatorController.readyHooks(inRecords: records) == 3, "ready hooks counted")
    expect(OperatorController.readyHooks(inRecords: "startup stage=client_relay_ready elapsed_ms=1") == 0,
           "relay-only stages are not media readiness")
    var framer = OperatorRecordBuffer()
    let record = Data("Public IPv4 exit verified: VPS IP matches.\nrelay prêts\n".utf8)
    let pieces = record.flatMap { framer.append(Data([$0])) }
    expect(pieces == ["Public IPv4 exit verified: VPS IP matches.", "relay prêts"],
           "single-byte chunks preserve complete records and UTF-8")
    print("ran: record mapping and hook accounting")
}

// ---------- Arguments: hook targets, internet mode, helper mode ----------
do {
    let oneHook = OperatorController.arguments(
        operatorDirectory: "/tmp/op", hookTarget: .hook1, useHelper: true)
    expect(oneHook == ["--operator-dir", "/tmp/op", "--internet-ipv4",
                      "--integrated-client", "--fresh-credentials", "--use-helper"], "one-hook arguments")
    let hooksArguments = OperatorController.arguments(
        operatorDirectory: "/tmp/op", hookTarget: .hooks30, useHelper: true)
    expect(hooksArguments == ["--operator-dir", "/tmp/op", "--internet-ipv4",
                              "--integrated-client", "--experimental-30", "--use-helper"], "hooks30 arguments")
    expect(OperatorController.arguments(operatorDirectory: "/tmp/op", hookTarget: .hooks40,
                                        useHelper: true).contains("--experimental-40"), "hooks40 flag")
    expect(OperatorController.arguments(operatorDirectory: "/tmp/op", hookTarget: .hooks60,
                                        useHelper: true).contains("--experimental-60"), "hooks60 flag")
    expect(!OperatorController.arguments(operatorDirectory: "/tmp/op", hookTarget: .hooks30,
                                         useHelper: false).contains("--use-helper"), "helper flag optional")
    let exclusions = try DirectIPv4Settings.parse("203.0.113.42, 198.51.100.0/24\n203.0.113.42/32")
    expect(exclusions == ["203.0.113.42", "198.51.100.0/24"], "normalize direct destinations")
    for bad in ["0.0.0.0/0", "198.51.100.2/24", "2001:db8::1", "example.test", "010.0.0.1"] {
        expect((try? DirectIPv4Settings.parse(bad)) == nil, "invalid direct destination rejected")
    }
    let direct = OperatorController.arguments(operatorDirectory: "/tmp/op", hookTarget: .hooks30,
                                              useHelper: true, directIPv4: exclusions)
    expect(Array(direct.suffix(4)) == ["--direct-ipv4", "203.0.113.42", "--direct-ipv4", "198.51.100.0/24"],
           "explicit direct routes reach operator arguments")
    print("ran: argument construction")
}

// ---------- Import validation ----------
do {
    let valid = makeOperatorDir("valid")
    let good = ProfileValidator.validate(operatorDirectory: valid)
    expect(good.isValid, "valid profile accepted")
    expect(good.relaySummary == "127.0.0.1:42434", "relay summary from client.cfg")
    expect(!good.usesCallLink, "static profile is not call-link mode")

    let missing = ProfileValidator.validate(operatorDirectory: makeOperatorDir("missing", dropKeys: ["turn_password"]))
    expect(!missing.isValid &&
           missing.issues.contains { $0.detail.contains("turn_password") }, "missing key explained")

    let loose = ProfileValidator.validate(operatorDirectory: makeOperatorDir("loose", looseConfig: true))
    expect(!loose.isValid && loose.issues.contains { $0.detail.contains("0600") }, "loose config mode explained")

    let relayFirst = ProfileValidator.validate(operatorDirectory: makeOperatorDir("rf", includeRelayFirst: true))
    expect(!relayFirst.isValid && relayFirst.issues.contains { $0.detail.contains("relay_first") },
           "relay_first rejected as operator-owned")

    let noWG = ProfileValidator.validate(operatorDirectory: makeOperatorDir("nowg", dropWireguard: true))
    expect(!noWG.isValid && noWG.issues.contains { $0.field == "wireguard.json" }, "missing wireguard.json explained")

    let noBin = ProfileValidator.validate(operatorDirectory: makeOperatorDir("nobin", dropBinaries: true))
    expect(!noBin.isValid && noBin.issues.contains { $0.detail.contains("wgtw_runtime") }, "missing binary explained")
    print("ran: import validation")
}

// ---------- Persistence ----------
do {
    let storeURL = URL(fileURLWithPath: work).appendingPathComponent("new-parent/profiles.json")
    let store = ProfileStore(libraryURL: storeURL)
    let a = Profile(name: "lab", operatorDirectory: work, hookTarget: .hooks40)
    var published = ProfileLibrary()
    let observation = store.$library.sink { published = $0 }
    try store.add(a)
    expect(published.selectedID == a.id && published.profiles == [a], "first import publishes selection")
    expect(FileManager.default.fileExists(atPath: storeURL.path), "first import creates profile directory and file")
    let b = Profile(name: "second", operatorDirectory: "/tmp", hookTarget: .hooks60)
    try store.add(b)
    expect(published.selectedID == b.id, "new import replaces the previous selection")
    let duplicate = try store.add(Profile(name: "same folder", operatorDirectory: work, hookTarget: .hooks60))
    expect(duplicate == a.id && published.profiles.count == 2, "repeat import selects existing profile")
    try store.select(id: b.id)
    observation.cancel()
    // A fresh store instance must see the same library (file round-trip).
    let reloaded = ProfileStore(libraryURL: storeURL)
    expect(reloaded.all().count == 2, "profiles persisted")
    expect(reloaded.selected()?.id == b.id, "selection persisted")
    expect(reloaded.selected()?.hookTarget == .hooks60, "hook target persisted")
    var updated = b
    updated.hookTarget = .hooks30
    updated.directIPv4 = ["203.0.113.42"]
    try reloaded.update(updated)
    expect(ProfileStore(libraryURL: storeURL).selected()?.hookTarget == .hooks30, "update persisted")
    expect(ProfileStore(libraryURL: storeURL).selected()?.directIPv4 == ["203.0.113.42"], "direct routes persisted")
    updated.hookTarget = .hook1
    try reloaded.update(updated)
    expect(ProfileStore(libraryURL: storeURL).selected()?.hookTarget == .hook1, "one-hook profile round trips")
    let mode = (try? FileManager.default.attributesOfItem(atPath: storeURL.path))?[.posixPermissions] as? NSNumber
    expect(mode?.intValue == 0o600, "library kept 0600")
    let invalidParent = URL(fileURLWithPath: work).appendingPathComponent("plain-file")
    try Data("fixture".utf8).write(to: invalidParent)
    let unavailable = ProfileStore(libraryURL: invalidParent.appendingPathComponent("profiles.json"))
    do {
        try unavailable.add(a)
        expect(false, "failed persistence must fail import")
    } catch {
        expect(unavailable.all().isEmpty, "failed import does not publish an in-memory profile")
    }
    print("ran: persistence")
}

// ---------- VK call link through the protected config path ----------
do {
    let dir = makeOperatorDir("calllink")
    let configPath = ((dir as NSString).appendingPathComponent("client") as NSString)
        .appendingPathComponent("client.cfg")
    let saved = try CallLinkStore.save(operatorDirectory: dir,
                                       link: "https://vk.me/join/synthetic-fixture-link")
    let text = String(data: FileManager.default.contents(atPath: configPath) ?? Data(), encoding: .utf8) ?? ""
    expect(text.contains("vk_call_link_file=\(saved)"), "config references the call-link file")
    let linkText = String(data: FileManager.default.contents(atPath: saved) ?? Data(), encoding: .utf8) ?? ""
    expect(linkText == "https://vk.me/join/synthetic-fixture-link", "link stored verbatim")
    let mode = (try? FileManager.default.attributesOfItem(atPath: saved))?[.posixPermissions] as? NSNumber
    expect(mode?.intValue == 0o600, "call-link file kept 0600")
    // Editing: rewrite through the same path.
    _ = try CallLinkStore.save(operatorDirectory: dir, link: "https://vk.me/join/revised")
    let revised = String(data: FileManager.default.contents(atPath: saved) ?? Data(), encoding: .utf8) ?? ""
    expect(revised == "https://vk.me/join/revised", "link edit replaces the file content")
    expect(FileManager.default.contents(atPath: configPath) == Data(text.utf8), "config preserved across edits")
    expect(!ProfileValidator.staticTURNKeys.contains { text.contains($0 + "=") }, "VK mode removes static TURN keys")
    let vkProfile = ProfileValidator.validate(operatorDirectory: dir)
    expect(vkProfile.isValid && vkProfile.usesCallLink, "VK-only profile accepted without static TURN keys")

    // A dangling destination cannot be written. The config must stay intact.
    let broken = text.replacingOccurrences(of: saved, with: dir + "/missing-parent/link")
    writeFile(configPath, broken, mode: 0o600)
    do {
        _ = try CallLinkStore.save(operatorDirectory: dir, link: "https://vk.ru/call/join/fixture")
        expect(false, "saving to an unavailable directory reports failure")
    } catch {
        expect(FileManager.default.contents(atPath: configPath) == Data(broken.utf8), "failed write leaves config intact")
        expect(FileManager.default.contents(atPath: saved) == Data(revised.utf8), "failed write preserves old link")
    }
    print("ran: VK call link protected path")
}

// ---------- Connection: targets reach the operator, partial readiness,
// reconnect with a changed target, startup failure, disconnect ----------
do {
    let validDir = makeOperatorDir("connect")
    let argsLog = (work as NSString).appendingPathComponent("args.log")
    setenv("WGTW_FAKE_ARGS_LOG", argsLog, 1)
    let controller = OperatorController(operatorBinary: fake)
    controller.onStateChange = { _ in }

    // hooks30: full readiness and connected derived from the backend.
    expect(controller.connect(operatorDirectory: validDir, hookTarget: .hooks30) != nil,
           "connect launches")
    let launched30 = controller.launchedArguments
    expect(launched30.contains("--experimental-30"), "hooks30 flag launched")
    expect(launched30.contains("--internet-ipv4"), "internet mode launched with hook profile")
    expect(launched30.contains("--use-helper"), "helper mode launched")
    expect(launched30.contains(validDir), "profile directory passed to the operator")
    waitFor({ controller.currentState() == .connected }, 5, "connected state")
    let snapshot = controller.snapshot()
    expect(snapshot.readyHooks == 30, "ready hooks reached the target (30)")
    expect(snapshot.runningTarget == .hooks30, "running target captured")

    controller.disconnect()
    waitFor({ controller.currentState() == .idle }, 8, "disconnect returns to idle")

    for target in [HookTarget.hooks40, .hooks60] {
        expect(controller.connect(operatorDirectory: validDir, hookTarget: target) != nil,
               "reconnect accepted for \(target.label)")
        expect(controller.launchedArguments.contains("--experimental-\(target.rawValue)"),
               "selected hook flag on reconnect")
        waitFor({ controller.currentState() == .connected }, 5, "reconnect connected")
        expect(controller.snapshot().readyHooks == target.rawValue, "full readiness for \(target.label)")
        controller.disconnect()
        waitFor({ controller.currentState() == .idle }, 8, "disconnect after \(target.label)")
    }

    // Partial readiness: one lane short; still connecting, honest counters.
    setenv("WGTW_FAKE_MODE", "partial", 1)
    expect(controller.connect(operatorDirectory: validDir, hookTarget: .hooks40) != nil,
           "partial connect accepted")
    let partialArgs = controller.launchedArguments
    expect(partialArgs.contains("--experimental-40"), "hooks40 flag launched")
    waitFor({ controller.snapshot().readyHooks == 39 }, 8, "partial readiness counted (39/40)")
    expect(controller.currentState() == .connecting, "partial readiness stays connecting")
    controller.disconnect()
    waitFor({ controller.currentState() == .idle }, 8, "partial disconnect")
    unsetenv("WGTW_FAKE_MODE")

    setenv("WGTW_FAKE_MODE", "interface_only", 1)
    expect(controller.connect(operatorDirectory: validDir, hookTarget: .hooks30) != nil,
           "start without egress verification")
    waitFor({ controller.snapshot().lastRecord.hasPrefix("Mac interface active.") }, 5, "interface stage received")
    expect(controller.currentState() == .connecting, "all hooks and an interface do not imply verified egress")
    controller.disconnect()
    waitFor({ controller.currentState() == .idle }, 8, "disconnect before egress verification")
    unsetenv("WGTW_FAKE_MODE")

    // Startup failure: the reason stays visible.
    setenv("WGTW_FAKE_MODE", "fail_startup", 1)
    expect(controller.connect(operatorDirectory: validDir, hookTarget: .hooks30) != nil,
           "failed-start connect begins")
    waitFor({
        if case .failed(let reason) = controller.currentState() {
            return reason.contains("relay allocation refused")
        }
        return false
    }, 8, "startup failure reason visible")
    unsetenv("WGTW_FAKE_MODE")
    // The controller keeps the failure reason visible; the process has
    // already exited, so there is nothing left to clean up in this layer.

    // The fake operator received the expected arguments (real child argv,
    // accumulated across every spawn).
    let logged = String(data: FileManager.default.contents(atPath: argsLog) ?? Data(), encoding: .utf8) ?? ""
    expect(logged.contains("--experimental-30") && logged.contains("--experimental-60")
           && logged.contains("--use-helper") && logged.contains("--internet-ipv4"),
           "operator argv log shows hook flags and helper mode")
    print("ran: connection lifecycle")
}

// Invalid inputs: a missing operator binary fails immediately.
do {
    let controller = OperatorController(operatorBinary: "/nonexistent/wgtw_mac_operator")
    expect(controller.connect(operatorDirectory: "/tmp", hookTarget: .hooks30) == nil,
           "missing binary rejected")
    expect(controller.currentState() != .connecting, "state not left connecting")
    print("ran: invalid inputs")
}

try? FileManager.default.removeItem(atPath: work)
if failures == 0 {
    print("ok: profiles, relay settings, hook targets, readiness, lifecycle")
    exit(0)
}
exit(1)
