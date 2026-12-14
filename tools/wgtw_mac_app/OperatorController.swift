// SPDX-License-Identifier: MIT
// App-side backend controller: spawns the native Mac operator (app mode,
// helper-based activation) as a child of this logged-in process, derives
// backend status from its sanitized record lines, and reports ready/target
// hooks. Pure Foundation so the same file compiles standalone for the local
// controller tests (swiftc) with a fake operator executable.
import Foundation

enum TunnelState: Equatable {
    case idle
    case connecting
    case connected
    case disconnecting
    case failed(String)
}

// A pipe read can split either a record or a UTF-8 character.
struct OperatorRecordBuffer {
    private var pending = Data()
    private var discarding = false

    mutating func append(_ chunk: Data) -> [String] {
        var lines: [String] = []
        for byte in chunk {
            if byte == 10 {
                if !discarding, let line = String(data: pending, encoding: .utf8) { lines.append(line) }
                pending.removeAll(keepingCapacity: true)
                discarding = false
            } else if !discarding {
                if pending.count == 8192 {
                    discarding = true
                } else {
                    pending.append(byte)
                }
            }
        }
        return lines
    }
}

final class OperatorController {
    static func state(forRecord line: String, previous: TunnelState) -> TunnelState {
        if line.hasPrefix("Connection stopped:") {
            let reason = line.dropFirst("Connection stopped:".count).trimmingCharacters(in: .whitespaces)
            return .failed(reason.isEmpty ? "operator stopped" : reason)
        }
        if line == "Public IPv4 exit verified: VPS IP matches.", previous == .connecting {
            return .connected
        }
        if line == "Stopping the owned WireGuard/relay session." {
            return .disconnecting
        }
        if line.hasPrefix("macOS administrator authentication is needed") {
            // App mode must never hit this; surface it as a setup error.
            return .failed("helper not installed: administrator prompt requested")
        }
        if line.hasPrefix("failed category=") || line.hasPrefix("bootstrap_failed") {
            return .failed(line)
        }
        return previous
    }

    private static func readyLane(in line: String) -> Int? {
        let prefix = "startup stage=client"
        guard line.hasPrefix(prefix),
              let stage = line.dropFirst(prefix.count).split(separator: " ").first,
              stage.hasSuffix("_media_ready") else { return nil }
        let suffix = stage.dropLast("_media_ready".count)
        return suffix.isEmpty ? 1 : Int(suffix)
    }

    static func readyHooks(inRecords text: String) -> Int {
        Set(text.split(separator: "\n").compactMap { readyLane(in: String($0)) }).count
    }

    static func arguments(operatorDirectory: String, hookTarget: HookTarget, useHelper: Bool,
                          directIPv4: [String] = []) -> [String] {
        var args = ["--operator-dir", operatorDirectory, "--internet-ipv4", "--integrated-client"]
        switch hookTarget {
        case .hook1: args.append("--fresh-credentials")
        case .hooks30: args.append("--experimental-30")
        case .hooks40: args.append("--experimental-40")
        case .hooks60: args.append("--experimental-60")
        }
        if useHelper { args.append("--use-helper") }
        for destination in directIPv4 { args += ["--direct-ipv4", destination] }
        return args
    }

    private var process: Process?
    private let queue = DispatchQueue(label: "net.wgtw.app.controller")
    private let operatorBinary: String
    private(set) var state: TunnelState = .idle
    private(set) var runningTarget: HookTarget?
    private(set) var readyHooks = 0
    private(set) var lastRecord: String = ""
    /// Arguments of the currently (or most recently) launched operator; the
    /// tests assert the hook flag and helper mode through this.
    private(set) var launchedArguments: [String] = []
    var onStateChange: ((TunnelState) -> Void)?
    var onProgress: (() -> Void)?

    /// - Parameter operatorBinary: absolute path of wgtw_mac_operator.
    init(operatorBinary: String) {
        self.operatorBinary = operatorBinary
    }

    func currentState() -> TunnelState {
        queue.sync { state }
    }

    func snapshot() -> (state: TunnelState, runningTarget: HookTarget?, readyHooks: Int, lastRecord: String) {
        queue.sync { (state, runningTarget, readyHooks, lastRecord) }
    }

    /// Connect: one operator session per attempt with the profile's hook
    /// target. A duplicate request while a session is live is rejected.
    /// Returns the launched arguments on success, nil when refused.
    @discardableResult
    func connect(operatorDirectory: String, hookTarget: HookTarget, useHelper: Bool = true,
                 directIPv4: [String] = []) -> [String]? {
        var launched: [String]?
        queue.sync {
            guard process == nil else { return }
            switch state {
            case .idle, .failed:
                break // A fresh attempt is allowed only from these states.
            default:
                return
            }
            let child = Process()
            child.executableURL = URL(fileURLWithPath: operatorBinary)
            let args = Self.arguments(operatorDirectory: operatorDirectory,
                                      hookTarget: hookTarget, useHelper: useHelper,
                                      directIPv4: directIPv4)
            child.arguments = args
            child.standardInput = FileHandle.nullDevice
            let pipe = Pipe()
            child.standardOutput = pipe
            child.standardError = FileHandle.nullDevice
            do {
                try child.run()
            } catch {
                state = .failed("operator launch failed: \(error.localizedDescription)")
                emit()
                return
            }
            process = child
            runningTarget = hookTarget
            readyHooks = 0
            lastRecord = ""
            readyLanes.removeAll(keepingCapacity: true)
            launchedArguments = args
            launched = args
            state = .connecting
            // One dedicated reader thread: availableData blocks until a
            // record chunk or EOF, so no notification races.
            let output = pipe.fileHandleForReading
            let reader = Thread { [weak self] in
                var records = OperatorRecordBuffer()
                while true {
                    let data = output.availableData
                    if data.isEmpty { break }
                    let lines = records.append(data)
                    if !lines.isEmpty {
                        self?.queue.async { [weak self] in
                            guard let self, self.process === child else { return }
                            self.consume(lines)
                        }
                    }
                }
                // Queue exit after the final records so an immediate
                // backend exit cannot hide its failure reason.
                child.waitUntilExit()
                self?.queue.async { [weak self] in
                    guard let self, self.process === child else { return }
                    self.finishExit()
                }
            }
            reader.stackSize = 1 << 18
            reader.start()
            emit()
        }
        return launched
    }

    /// Disconnect: SIGTERM to the operator; the operator owns child cleanup,
    /// interface lease stop and route teardown. Retry the stop request if the operator is slow.
    func disconnect() {
        queue.sync {
            guard state == .connecting || state == .connected else { return }
            state = .disconnecting
            emit()
            guard let child = process else { return }
            // SIGTERM: the operator's documented graceful-stop trigger.
            kill(child.processIdentifier, SIGTERM)
            let deadline = Date().addingTimeInterval(12)
            DispatchQueue.global().async {
                while Date() < deadline, child.isRunning {
                    usleep(100_000)
                }
                if child.isRunning {
                    child.terminate() // SIGTERM
                }
            }
        }
    }

    private func finishExit() {
        switch state {
        case .disconnecting, .connected:
            state = .idle
        case .connecting:
            state = .failed(lastRecord.isEmpty ? "operator exited during startup" : lastRecord)
        default:
            break
        }
        process = nil
        readyLanes.removeAll()
        readyHooks = 0
        emit()
    }

    private func consume(_ lines: [String]) {
        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }
            if let lane = Self.readyLane(in: trimmed), let target = runningTarget,
               (1...target.rawValue).contains(lane) {
                readyLanes.insert(lane)
            }
            if trimmed.hasPrefix("Relay lane "), trimmed.hasSuffix(" disabled."),
               let lane = Int(trimmed.dropFirst("Relay lane ".count).dropLast(" disabled.".count)) {
                readyLanes.remove(lane)
            }
            lastRecord = trimmed
            if state != .disconnecting {
                state = Self.state(forRecord: trimmed, previous: state)
            }
        }
        readyHooks = readyLanes.count
        emit()
    }

    private var readyLanes = Set<Int>()

    /// Invoked on the controller queue; the UI layer hops to main itself.
    private func emit() {
        onStateChange?(state)
        onProgress?()
    }
}
