// SPDX-License-Identifier: MIT
// Profile model, persistence, and validation for the WGTW Mac app.
//
// A profile references an existing native-operator directory in place (the
// operator contract, mac_operator.cpp): DIR/client/client.cfg is the
// protected key=value client configuration (0600), DIR/client/wireguard.json
// is the WireGuard interface profile, and DIR/client holds the staged
// native binaries. Validation mirrors what the operator and the runtime
// config parser actually require, so Connect stays disabled with a concrete
// explanation while anything is missing.
//
// The VK call link never lives in this store, in arguments, or in logs: it
// is written through the existing protected config path — the file named by
// client.cfg's vk_call_link_file key (created 0600 if absent, with the
// key appended to client.cfg).
import Combine
import Foundation

enum HookTarget: Int, CaseIterable, Codable {
    case hook1 = 1
    case hooks30 = 30
    case hooks40 = 40
    case hooks60 = 60

    var label: String { rawValue == 1 ? "1 hook" : "\(rawValue) hooks" }
}

struct Profile: Codable, Equatable, Identifiable {
    let id: UUID
    var name: String
    var operatorDirectory: String
    var hookTarget: HookTarget
    var directIPv4: [String]?
    // Retained for decoding old diagnostic profiles without offering Connect on them.
    var checkOnly: Bool?

    init(name: String, operatorDirectory: String, hookTarget: HookTarget, id: UUID = UUID()) {
        self.id = id
        self.name = name
        self.operatorDirectory = operatorDirectory
        self.hookTarget = hookTarget
        self.directIPv4 = nil
    }
}

enum DirectIPv4Settings {
    static func parse(_ text: String) throws -> [String] {
        let entries = text.split(whereSeparator: { $0 == "," || $0.isWhitespace })
        guard entries.count <= 16 else { throw CocoaError(.formatting) }
        var result: [String] = []
        for entry in entries {
            let parts = entry.split(separator: "/", omittingEmptySubsequences: false)
            guard (1...2).contains(parts.count), let first = parts.first else {
                throw CocoaError(.formatting)
            }
            let octets = first.split(separator: ".", omittingEmptySubsequences: false)
            let bytes = octets.compactMap { UInt8($0) }
            guard octets.count == 4, bytes.count == 4,
                  zip(octets, bytes).allSatisfy({ $0.0 == String($0.1) }) else {
                throw CocoaError(.formatting)
            }
            let bits = parts.count == 2 ? Int(parts[1]) ?? 0 : 32
            guard (1...32).contains(bits) else { throw CocoaError(.formatting) }
            let address = bytes.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            guard address & (UInt32.max >> bits) == 0 else { throw CocoaError(.formatting) }
            let normalized = bits == 32 ? String(first) : "\(first)/\(bits)"
            if !result.contains(normalized) { result.append(normalized) }
        }
        return result
    }
}

// Persisted selection: profiles plus the currently selected id. Stored as
// JSON so tests can point the store at a scratch file.
struct ProfileLibrary: Codable, Equatable {
    var profiles: [Profile] = []
    var selectedID: UUID?
}

// Owned by the app UI. Publish only after the new library is persisted.
final class ProfileStore: ObservableObject {
    private let libraryURL: URL
    @Published private(set) var library: ProfileLibrary

    init(libraryURL: URL) {
        self.libraryURL = libraryURL
        if let data = try? Data(contentsOf: libraryURL),
           let decoded = try? JSONDecoder().decode(ProfileLibrary.self, from: data) {
            library = decoded
        } else {
            library = ProfileLibrary()
        }
    }

    @discardableResult
    func add(_ profile: Profile) throws -> UUID {
        var next = library
        let existing = all().first { $0.operatorDirectory == profile.operatorDirectory }
        if existing == nil { next.profiles.append(profile) }
        let id = existing?.id ?? profile.id
        next.selectedID = id
        try save(next)
        return id
    }

    func update(_ profile: Profile) throws {
        var next = library
        guard let index = next.profiles.firstIndex(where: { $0.id == profile.id }) else { return }
        next.profiles[index] = profile
        try save(next)
    }

    func remove(id: UUID) throws {
        var next = library
        next.profiles.removeAll { $0.id == id }
        if next.selectedID == id { next.selectedID = next.profiles.first { $0.checkOnly != true }?.id }
        try save(next)
    }

    func select(id: UUID) throws {
        guard id != library.selectedID, library.profiles.contains(where: { $0.id == id }) else { return }
        var next = library
        next.selectedID = id
        try save(next)
    }

    func selected() -> Profile? { all().first { $0.id == library.selectedID } }
    func all() -> [Profile] { library.profiles.filter { $0.checkOnly != true } }

    private func save(_ next: ProfileLibrary) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try FileManager.default.createDirectory(at: libraryURL.deletingLastPathComponent(),
                                                withIntermediateDirectories: true)
        try replacePrivateFile(libraryURL.path, with: encoder.encode(next))
        library = next
    }
}

// The profile contract the operator enforces, checked before Connect.
struct ProfileValidation {
    struct Issue: Equatable, Hashable {
        let field: String
        let detail: String
    }

    let issues: [Issue]
    var isValid: Bool { issues.isEmpty }
    /// Relay endpoint for display (from client.cfg), when present.
    let relaySummary: String?
    /// True when client.cfg references a VK call-link file (bootstrap mode).
    let usesCallLink: Bool
    /// Path the VK call link must be written to (from vk_call_link_file).
    let callLinkPath: String?
}

enum ProfileValidator {
    static let requiredClientKeys = ["cert_pem_path", "key_pem_path", "peer_fingerprint",
                                     "local_bind_port", "wg_peer_port", "server_media_address",
                                     "server_media_port"]
    static let staticTURNKeys = ["turn_host", "turn_port", "turn_username", "turn_password"]

    static func configEntry(_ line: String) -> (key: String, value: String)? {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.hasPrefix("#"), let separator = trimmed.firstIndex(of: "=") else { return nil }
        return (String(trimmed[..<separator]).trimmingCharacters(in: .whitespaces),
                String(trimmed[trimmed.index(after: separator)...]).trimmingCharacters(in: .whitespaces))
    }
    static let hookBinaries = ["wgtw_runtime", "wgtw-wireguard", "wgtw_shared_runtime"]

    static func validate(operatorDirectory: String, fileManager: FileManager = .default) -> ProfileValidation {
        var issues: [ProfileValidation.Issue] = []
        let client = (operatorDirectory as NSString).appendingPathComponent("client")
        var relaySummary: String?
        var callLinkPath: String?
        var usesCallLink = false

        // Protected base config: must exist, be a regular 0600 file owned by
        // this user (the protected_file contract), and carry the required
        // keys the runtime parser enforces.
        let configPath = (client as NSString).appendingPathComponent("client.cfg")
        var configKeys: [String: String] = [:]
        if let attributes = try? fileManager.attributesOfItem(atPath: configPath),
           let permissions = attributes[FileAttributeKey.posixPermissions] as? NSNumber {
            let mode = permissions.intValue
            let ownerID = (attributes[FileAttributeKey.ownerAccountID] as? NSNumber)?.intValue ?? -1
            if ownerID != getuid() {
                issues.append(ProfileValidation.Issue(field: "client.cfg",
                    detail: "must be owned by this user (uid \(getuid()))"))
            }
            if mode & 0o077 != 0 {
                issues.append(ProfileValidation.Issue(field: "client.cfg",
                    detail: String(format: "must be mode 0600 (found %o)", mode)))
            }
            if let raw = fileManager.contents(atPath: configPath),
               let text = String(data: raw, encoding: .utf8) {
                for line in text.split(separator: "\n") {
                    if let entry = configEntry(String(line)) { configKeys[entry.key] = entry.value }
                }
            } else {
                issues.append(ProfileValidation.Issue(field: "client.cfg", detail: "unreadable"))
            }
        } else {
            issues.append(ProfileValidation.Issue(field: "client.cfg", detail: "missing (expected \(configPath))"))
        }

        for key in requiredClientKeys where configKeys[key]?.isEmpty ?? true {
            issues.append(ProfileValidation.Issue(field: "client.cfg", detail: "missing required key \(key)"))
        }
        for key in ["relay_first", "credential_pool_dir", "credential_pool_slot"] where configKeys[key] != nil {
            issues.append(ProfileValidation.Issue(field: "client.cfg", detail: "remove \(key); the operator owns it"))
        }
        if let link = configKeys["vk_call_link_file"] {
            usesCallLink = true
            callLinkPath = link
            let path = resolvePath(link, relativeTo: client)
            if link.isEmpty || !isPrivateFile(path, fileManager: fileManager) ||
                ((try? fileManager.attributesOfItem(atPath: path)[.size] as? NSNumber)?.intValue ?? 0) == 0 {
                issues.append(ProfileValidation.Issue(field: "VK call link", detail: "save a link in a private file owned by this user"))
            }
            if staticTURNKeys.contains(where: { configKeys[$0] != nil }) {
                issues.append(ProfileValidation.Issue(field: "client.cfg", detail: "remove static TURN settings when using a VK call link"))
            }
        } else {
            for key in staticTURNKeys where configKeys[key]?.isEmpty ?? true {
                issues.append(ProfileValidation.Issue(field: "client.cfg", detail: "missing required key \(key)"))
            }
            if let host = configKeys["turn_host"], let port = configKeys["turn_port"] {
                relaySummary = "\(host):\(port)"
            }
        }

        // WireGuard interface profile: JSON with the ports the activation
        // and route checks rely on.
        let wireguardPath = (client as NSString).appendingPathComponent("wireguard.json")
        if let raw = fileManager.contents(atPath: wireguardPath),
           let object = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] {
            for key in ["peer_ip", "endpoint_port", "listen_port"] where object[key] == nil {
                issues.append(ProfileValidation.Issue(field: "wireguard.json", detail: "missing required key \(key)"))
            }
            if let keyFile = object["private_key_file"] as? String,
               let attributes = try? fileManager.attributesOfItem(atPath: keyFile),
               let mode = attributes[.posixPermissions] as? NSNumber,
               mode.intValue & 0o077 != 0 {
                issues.append(ProfileValidation.Issue(field: "wireguard.json", detail: "private key file must be mode 0600"))
            }
        } else {
            issues.append(ProfileValidation.Issue(field: "wireguard.json", detail: "missing or not JSON (expected \(wireguardPath))"))
        }

        // Staged native binaries the operator execs.
        for binary in hookBinaries {
            let path = (client as NSString).appendingPathComponent(binary)
            if !fileManager.isExecutableFile(atPath: path) {
                issues.append(ProfileValidation.Issue(field: "client/", detail: "missing executable \(binary)"))
            }
        }

        return ProfileValidation(issues: issues, relaySummary: relaySummary,
                                 usesCallLink: usesCallLink, callLinkPath: callLinkPath)
    }
}

private func resolvePath(_ path: String, relativeTo directory: String) -> String {
    path.hasPrefix("/") ? path : (directory as NSString).appendingPathComponent(path)
}

private func isPrivateFile(_ path: String, fileManager: FileManager) -> Bool {
    guard let attributes = try? fileManager.attributesOfItem(atPath: path),
          attributes[.type] as? FileAttributeType == .typeRegular,
          let mode = attributes[.posixPermissions] as? NSNumber,
          let owner = attributes[.ownerAccountID] as? NSNumber else { return false }
    return mode.intValue & 0o077 == 0 && owner.uint32Value == getuid()
}

// Stage beside the destination with mode 0600 from the first byte written.
// Rename only after the write and close succeed. A failed write leaves the
// existing destination intact and removes the temporary file.
private func replacePrivateFile(_ path: String, with data: Data) throws {
    let directory = (path as NSString).deletingLastPathComponent
    var pattern = Array((directory + "/.wgtw-save-XXXXXX").utf8CString)
    let fd = mkstemp(&pattern)
    guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    let temporary = String(cString: pattern)
    defer { _ = unlink(temporary) }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    do {
        try file.write(contentsOf: data)
        try file.close()
        guard rename(temporary, path) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
    } catch {
        try? file.close()
        throw error
    }
}

enum CallLinkStore {
    /// Updating an existing VK link never rewrites client.cfg. When switching
    /// from static TURN, save the link first and then switch the config.
    static func save(operatorDirectory: String, link: String, fileManager: FileManager = .default) throws -> String {
        let client = (operatorDirectory as NSString).appendingPathComponent("client")
        let configPath = (client as NSString).appendingPathComponent("client.cfg")
        guard isPrivateFile(configPath, fileManager: fileManager),
              let raw = fileManager.contents(atPath: configPath),
              let config = String(data: raw, encoding: .utf8) else {
            throw CocoaError(.fileReadNoPermission)
        }
        let lines = config.components(separatedBy: "\n")
        let linkEntries = lines.compactMap(ProfileValidator.configEntry).filter { $0.key == "vk_call_link_file" }
        guard linkEntries.count <= 1, !link.isEmpty, link.utf8.count <= 2048,
              !link.contains(where: { $0.isNewline || $0 == "\0" }) else {
            throw CocoaError(.fileWriteInvalidFileName)
        }

        let configured = linkEntries.first?.value
        let path = configured.map { resolvePath($0, relativeTo: client) } ?? (client + "/call-link.txt")
        guard !path.isEmpty, configured != "",
              !path.contains(where: { $0.isNewline || $0 == "\0" }),
              URL(fileURLWithPath: path).resolvingSymlinksInPath() !=
                  URL(fileURLWithPath: configPath).resolvingSymlinksInPath() else {
            throw CocoaError(.fileWriteInvalidFileName)
        }
        if (try? fileManager.attributesOfItem(atPath: path)) != nil,
           !isPrivateFile(path, fileManager: fileManager) {
            throw CocoaError(.fileWriteNoPermission)
        }
        let staticLines = lines.filter {
            guard let entry = ProfileValidator.configEntry($0) else { return true }
            return !ProfileValidator.staticTURNKeys.contains(entry.key)
        }
        try replacePrivateFile(path, with: Data(link.utf8))
        if configured == nil || staticLines.count != lines.count {
            var updated = staticLines
            if configured == nil {
                while updated.last == "" { updated.removeLast() }
                updated.append("vk_call_link_file=\(path)")
                updated.append("")
            }
            try replacePrivateFile(configPath, with: Data(updated.joined(separator: "\n").utf8))
        }
        return path
    }
}
