// SPDX-License-Identifier: MIT
// Fake operator backend for the local controller tests: prints the same
// sanitized record lines the native operator prints, reacts to SIGTERM with
// the graceful-stop records, and supports scripted failure modes. The hook
// target is taken from the --experimental-NN argument exactly like the real
// operator's, and the full argument vector is logged for fixture assertions.
//   fake_operator [--mode success|partial|fail_startup|hang|exit_nonzero]
// Environment: WGTW_FAKE_MODE selects a mode; WGTW_FAKE_ARGS_LOG receives
// the argument vector (one argument per line).
import Foundation

signal(SIGTERM) { _ in
    FileHandle.standardOutput.write(Data("Stopping the owned WireGuard/relay session.\n".utf8))
    exit(0)
}

var mode = ProcessInfo.processInfo.environment["WGTW_FAKE_MODE"] ?? "success"
var arguments = CommandLine.arguments
if let argsLog = ProcessInfo.processInfo.environment["WGTW_FAKE_ARGS_LOG"] {
    // Append: the fixtures assert on the accumulated argument vectors of
    // every spawn, one line per launch.
    let handle = FileHandle(forWritingAtPath: argsLog) ?? {
        FileManager.default.createFile(atPath: argsLog, contents: nil)
        return FileHandle(forWritingAtPath: argsLog)!
    }()
    handle.seekToEndOfFile()
    handle.write(Data((arguments.joined(separator: " ") + "\n").utf8))
    try? handle.close()
}

var hookTarget = 1
var useHelperSeen = false
var operatorDirSeen = false
var index = 1
while index < arguments.count {
    let value = arguments[index]
    if value == "--mode" && index + 1 < arguments.count {
        mode = arguments[index + 1]
        index += 2
        continue
    }
    if value.hasPrefix("--experimental-"), let parsed = Int(value.dropFirst("--experimental-".count)) {
        hookTarget = parsed
    }
    if value == "--use-helper" { useHelperSeen = true }
    if value == "--operator-dir" && index + 1 < arguments.count { operatorDirSeen = true }
    index += 1
}

func emit(_ line: String) {
    FileHandle.standardOutput.write(Data((line + "\n").utf8))
}

emit("startup stage=relay_dial elapsed_ms=12")
if mode == "fail_startup" {
    emit("failed category=turn_allocation code=401")
    emit("Connection stopped: relay allocation refused")
    exit(3)
}
if mode == "exit_nonzero" {
    Thread.sleep(forTimeInterval: 600) // killed by the controller's escalation
}

// Readiness stages: distinct per-lane media records, like the real
// operator's "startup stage=clientN_media_ready" lines.
let readyCount = mode == "partial" ? max(hookTarget - 1, 0) : hookTarget
for lane in 0..<max(readyCount, 0) {
    let laneName = lane == 0 ? "client" : "client\(lane + 1)"
    emit("startup stage=\(laneName)_relay_ready elapsed_ms=\(20 + lane * 5)")
    emit("startup stage=\(laneName)_media_ready elapsed_ms=\(25 + lane * 5)")
}

if mode != "partial" {
    emit("Mac interface active. Checking the tunnel.")
    if mode == "interface_only" {
        while true { usleep(200_000) }
    }
    emit("Public IPv4 exit verified: VPS IP matches.")
}

while true { usleep(200_000) } // graceful SIGTERM path ends earlier
