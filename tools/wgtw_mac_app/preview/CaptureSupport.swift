// SPDX-License-Identifier: MIT
// Development-only window capture and scripted driving for visual
// verification.
//
// Compiled into the preview target and into WGTW_BUILD_CAPTURE=1 app builds;
// the shipping app builds from build_wgtw_app.sh without this file. Capture
// is off unless WGTW_CAPTURE_DIR is set, and it captures this process's own
// window through the window server, so the real Liquid Glass compositing
// appears in the image. The driver only ever acts on this process's own
// accessibility tree and own window frame, which needs no extra permission.
//
// Capture environment:
//   WGTW_CAPTURE_DIR        output directory (capture is off when unset)
//   WGTW_CAPTURE_MODE       "still" (default) or "sequence"
//   WGTW_CAPTURE_APPEARANCE "light" | "dark"
//   WGTW_CAPTURE_FRAMES     sequence length in frames (default 120)
//   WGTW_CAPTURE_FPS        sequence rate (default 30)
//   WGTW_CAPTURE_PREFIX     file prefix (default "frame")
//   WGTW_CAPTURE_EXIT       "1" terminates the app when capture finishes
//
// Driver environment (comma-separated steps, each name@seconds):
//   WGTW_DEV_DRIVER  "hover@4"     move this window so the real cursor sits
//                                  over the primary action (a genuine hover)
//                  "connect@6"    press the primary action button via its
//                                  accessibility action (Connect/Disconnect)
//                  "close@12"     close the main window (app stays running)
//                  "menubar@15"   press the menu-bar status item, read the
//                                  menu titles, press "Open WGTW"
//                  "statusshot@3" capture the status item's own window
import AppKit
import ApplicationServices
import CoreGraphics
import Darwin
import Foundation

enum UICapture {
    private typealias CreateImageFn = @convention(c) (CGRect, UInt32, UInt32, UInt32) -> Unmanaged<CGImage>?

    static func install() {
        let environment = ProcessInfo.processInfo.environment
        guard let directory = environment["WGTW_CAPTURE_DIR"], !directory.isEmpty else { return }
        let mode = environment["WGTW_CAPTURE_MODE"] ?? "still"
        let appearance = environment["WGTW_CAPTURE_APPEARANCE"]
        let frames = Int(environment["WGTW_CAPTURE_FRAMES"] ?? "") ?? 120
        let fps = Double(environment["WGTW_CAPTURE_FPS"] ?? "") ?? 30
        let prefix = environment["WGTW_CAPTURE_PREFIX"] ?? "frame"
        let shouldExit = environment["WGTW_CAPTURE_EXIT"] == "1"
        let output = URL(fileURLWithPath: directory, isDirectory: true)
        try? FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)

        DispatchQueue.main.async {
            NSApp.setActivationPolicy(.regular)
            NSApp.activate(ignoringOtherApps: true)
            NSApp.windows.first?.makeKeyAndOrderFront(nil)
            if let appearance, let named = NSAppearance(named: appearance == "dark" ? .darkAqua : .aqua) {
                NSApp.appearance = named
            }
            waitForWindow { window in
                guard let window else { return }
                if mode == "sequence" {
                    captureSequence(to: output, prefix: prefix,
                                    frames: frames, fps: fps, exit: shouldExit)
                } else {
                    captureOnce(window: window, to: output, prefix: prefix, exit: shouldExit)
                }
                DevDriver.run(window: window)
            }
        }
    }

    /// An inactive window renders accent tints desaturated, so wait until the
    /// app is actually active before capturing.
    private static func waitForWindow(_ body: @escaping (NSWindow?) -> Void, attempt: Int = 0) {
        if let window = NSApp.windows.first(where: { $0.isVisible && $0.contentView != nil }),
           NSApp.isActive || attempt >= 150 {
            if attempt >= 150 {
                FileHandle.standardError.write(Data("capture: app still inactive, capturing anyway\n".utf8))
            }
            // Let the first frame and the glass compositor settle.
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.9) { body(window) }
        } else if attempt < 150 {
            NSApp.activate(ignoringOtherApps: true)
            if let content = NSApp.windows.first(where: { $0.isVisible && $0.contentView != nil }) {
                content.makeKeyAndOrderFront(nil)
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { waitForWindow(body, attempt: attempt + 1) }
        } else {
            FileHandle.standardError.write(Data("capture: no window\n".utf8))
            body(nil)
        }
    }

    /// The main content window, re-resolved on every tick so a closed and
    /// reopened window is still captured.
    static func contentWindow() -> NSWindow? {
        NSApp.windows.first(where: { $0.isVisible && $0.contentView != nil })
    }

    private static func captureOnce(window: NSWindow, to directory: URL, prefix: String, exit: Bool) {
        let url = directory.appendingPathComponent("\(prefix).png")
        if write(window: window, to: url) {
            print("capture: \(url.path)")
        }
        if exit { NSApp.terminate(nil) }
    }

    private static func captureSequence(to directory: URL, prefix: String,
                                        frames: Int, fps: Double, exit: Bool) {
        var remaining = frames
        let interval = 1.0 / max(fps, 1)
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now(), repeating: interval, leeway: .milliseconds(1))
        timer.setEventHandler {
            let index = frames - remaining
            let url = directory.appendingPathComponent(String(format: "%@-%04d.png", prefix, index))
            if let window = contentWindow() {
                _ = write(window: window, to: url)
            }
            remaining -= 1
            if remaining <= 0 {
                timer.cancel()
                print("capture: \(frames) frames in \(directory.path)")
                if exit { NSApp.terminate(nil) }
            }
        }
        timer.resume()
    }

    static func write(window: NSWindow, to url: URL) -> Bool {
        guard let handle = dlopen(nil, RTLD_NOW),
              let symbol = dlsym(handle, "CGWindowListCreateImage") else { return false }
        let create = unsafeBitCast(symbol, to: CreateImageFn.self)
        // WGTW_CAPTURE_SCREEN=1 composites the whole screen, so a translucent
        // window is captured with the real desktop behind it.
        let wholeScreen = ProcessInfo.processInfo.environment["WGTW_CAPTURE_SCREEN"] == "1"
        let option = wholeScreen ? UInt32(1 << 0) : UInt32(1 << 3) // on-screen only / window
        let id = wholeScreen ? UInt32(0) : UInt32(window.windowNumber)
        let imageOptions: UInt32 = (1 << 0) | (1 << 3) // ignore framing, best resolution
        guard let image = create(.null, option, id, imageOptions)?.takeRetainedValue() else {
            return false
        }
        let representation = NSBitmapImageRep(cgImage: image)
        guard let data = representation.representation(using: .png, properties: [:]) else { return false }
        return (try? data.write(to: url)) != nil
    }
}

/// Scripted verification for development builds: presses this app's own
/// buttons and status item through the accessibility tree, and produces a
/// genuine hover by moving this app's own window under the real cursor. All
/// of that acts on windows this process owns, so no TCC permission applies.
private enum DevDriver {
    private static var window: NSWindow?

    static func run(window rootWindow: NSWindow) {
        let script = ProcessInfo.processInfo.environment["WGTW_DEV_DRIVER"] ?? ""
        guard !script.isEmpty else { return }
        self.window = rootWindow
        let steps = script.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        DispatchQueue.global(qos: .userInitiated).async {
            for step in steps.prefix(16) {
                let parts = step.split(separator: "@")
                guard let name = parts.first else { continue }
                let delay = parts.count > 1 ? Double(parts[1]) ?? 0 : 0
                Thread.sleep(forTimeInterval: delay)
                switch name {
                case "hover": hover()
                case "connect", "disconnect": pressPrimaryAction()
                case "close": closeWindow()
                case "menubar": openMenuBarMenu()
                case "statusshot": statusShot()
                case "menushot": menuShots()
                case "wins": logWindows()
                case "statusrect": statusRectShot()
                case "axdump": axDump()
                default:
                    // "segment<NN>@t": press that hook segment by title.
                    if name.hasPrefix("segment") {
                        pressSegment(String(name.dropFirst("segment".count)))
                    }
                    continue
                }
            }
        }
    }

    private static func say(_ text: String) {
        FileHandle.standardOutput.write(Data("driver: \(text)\n".utf8))
    }

    // MARK: Accessibility helpers (own process only)

    private static func attribute(_ element: AXUIElement, _ name: String) -> CFTypeRef? {
        var value: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, name as CFString, &value) == .success else { return nil }
        return value
    }

    private static func children(_ element: AXUIElement) -> [AXUIElement] {
        (attribute(element, kAXChildrenAttribute) as? [AXUIElement]) ?? []
    }

    private static func string(_ element: AXUIElement, _ name: String) -> String? {
        attribute(element, name) as? String
    }

    /// Depth-first search for a button whose label matches any of `labels`.
    private static func findButton(labels: [String], in element: AXUIElement,
                                   depth: Int = 10) -> AXUIElement? {
        guard depth >= 0 else { return nil }
        if string(element, kAXRoleAttribute) == kAXButtonRole {
            let texts = [string(element, kAXDescriptionAttribute),
                         string(element, kAXTitleAttribute),
                         string(element, kAXValueAttribute) as String?]
            if texts.contains(where: { $0.map { label in labels.contains(label) } == true }) {
                return element
            }
        }
        for child in children(element) {
            if let found = findButton(labels: labels, in: child, depth: depth - 1) { return found }
        }
        return nil
    }

    private static func appElement() -> AXUIElement { AXUIElementCreateApplication(getpid()) }

    /// SwiftUI accessibility actions run inline on the calling thread, so a
    /// button press must happen on the main actor or the handler's actor
    /// assertion traps. Everything is queued asynchronously: the driver's
    /// step delays provide the ordering, and a synchronous wait would risk
    /// deadlocking against a busy main thread.
    private static func pressOnMain(_ element: AXUIElement, _ what: String) {
        DispatchQueue.main.async {
            let error = AXUIElementPerformAction(element, kAXPressAction as CFString)
            say("\(what) press error=\(error.rawValue)")
        }
    }

    private static func frame(_ element: AXUIElement) -> CGRect? {
        guard let value = attribute(element, "AXFrame") else { return nil }
        var rect = CGRect.zero
        guard AXValueGetValue(value as! AXValue, .cgRect, &rect) else { return nil }
        return rect
    }

    // MARK: Steps

    /// Move this window so the real cursor rests on the primary action.
    private static func hover() {
        DispatchQueue.main.async {
            guard let window = UICapture.contentWindow() ?? window else { return }
            let labels = ["Connect", "Disconnect", "Cancel"]
            guard let button = findButton(labels: labels, in: appElement()),
                  let buttonFrame = frame(button) else {
                say("hover: primary action not found")
                return
            }
            let cursor = NSEvent.mouseLocation // bottom-left origin, global
            let height = window.screen?.frame.maxY ?? NSScreen.main?.frame.maxY ?? 900
            // AX frames use the top-left origin: convert the button center.
            let buttonNS = CGPoint(x: buttonFrame.midX, y: height - buttonFrame.midY)
            var target = window.frame
            target.origin.x += cursor.x - buttonNS.x
            target.origin.y += cursor.y - buttonNS.y
            window.setFrame(target, display: true, animate: false)
            say("hover: button \(buttonFrame) now under cursor at \(cursor)")
        }
    }

    /// Press the primary action through its accessibility action.
    private static func pressPrimaryAction() {
        say("connect: searching for the primary action")
        let labels = ["Connect", "Disconnect", "Cancel"]
        guard let button = findButton(labels: labels, in: appElement()) else {
            say("connect: primary action not found")
            return
        }
        say("connect: found, pressing")
        pressOnMain(button, "primary action")
    }

    /// Segmented-picker segments expose themselves as radio buttons.
    private static func pressSegment(_ title: String) {
        guard let segment = findSegment(titled: title, in: appElement()) else {
            say("segment: no segment \(title)")
            return
        }
        say("segment: found \(title), pressing")
        pressOnMain(segment, "segment \(title)")
    }

    private static func findSegment(titled title: String, in element: AXUIElement,
                                    depth: Int = 10) -> AXUIElement? {
        guard depth >= 0 else { return nil }
        if string(element, kAXRoleAttribute) == "AXRadioButton" {
            let texts = [string(element, kAXDescriptionAttribute),
                         string(element, kAXTitleAttribute),
                         string(element, kAXValueAttribute) as String?]
            if texts.contains(where: { $0 == title }) { return element }
        }
        for child in children(element) {
            if let found = findSegment(titled: title, in: child, depth: depth - 1) { return found }
        }
        return nil
    }

    private static func closeWindow() {
        DispatchQueue.main.async {
            guard let window = UICapture.contentWindow() ?? window else { return }
            window.performClose(nil)
            say("window closed")
        }
    }

    /// Capture this app's status-item window (the dragon in the menu bar).
    /// Runs on the driver thread: pure CG window queries, no AppKit state.
    private static func statusShot() {
        guard let output = ProcessInfo.processInfo.environment["WGTW_CAPTURE_DIR"],
              !output.isEmpty else { return }
        let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? []
        let pid = Int(getpid())
        for info in list where (info[kCGWindowOwnerPID as String] as? Int) == pid {
            guard let bounds = info[kCGWindowBounds as String] as? [String: CGFloat],
                  let y = bounds["Y"], let h = bounds["Height"],
                  h <= 44, y <= 30 else { continue } // the menu-bar strip
            let name = info[kCGWindowName as String] as? String
            let id = (info[kCGWindowNumber as String] as? Int) ?? 0
            let windowID = CGWindowID(id)
            let url = URL(fileURLWithPath: output).appendingPathComponent("statusbar.png")
            if let image = windowImage(windowID),
               (try? image.write(to: url)) != nil {
                say("statusshot: window \(windowID) name=\(name ?? "—") bounds=\(bounds) -> \(url.path)")
                return
            }
        }
        say("statusshot: no status item window found")
    }

    /// Capture every app-owned on-screen window except the main content
    /// window: the status item and, while open, the status menu.
    private static func menuShots() {
        guard let output = ProcessInfo.processInfo.environment["WGTW_CAPTURE_DIR"],
              !output.isEmpty else { return }
        let main = UICapture.contentWindow()?.windowNumber
        let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? []
        let pid = Int(getpid())
        var index = 0
        for info in list where (info[kCGWindowOwnerPID as String] as? Int) == pid {
            let id = (info[kCGWindowNumber as String] as? Int) ?? 0
            guard id != main else { continue }
            let url = URL(fileURLWithPath: output).appendingPathComponent("extra-\(index).png")
            if let image = windowImage(CGWindowID(id)),
               (try? image.write(to: url)) != nil {
                say("menushot: window \(id) -> \(url.path)")
                index += 1
            }
        }
    }

    private static func windowImage(_ id: CGWindowID) -> Data? {
        guard let handle = dlopen(nil, RTLD_NOW),
              let symbol = dlsym(handle, "CGWindowListCreateImage") else { return nil }
        let create = unsafeBitCast(symbol, to: CreateImageFnAlias.self)
        guard let image = create(.null, UInt32(1 << 3), id, UInt32((1 << 0) | (1 << 3)))?
            .takeRetainedValue() else { return nil }
        let representation = NSBitmapImageRep(cgImage: image)
        return representation.representation(using: .png, properties: [:])
    }

    /// Capture the menu-bar region around the status item, located through
    /// its accessibility frame (top-left origin). Pressing the item would
    /// open a tracking menu that blocks this process, so this is read-only.
    private static func statusRectShot() {
        say("statusrect: querying the extras menu bar")
        let app = appElement()
        guard let extrasValue = attribute(app, "AXExtrasMenuBar") else {
            say("statusrect: no extras menu bar")
            return
        }
        let extras = extrasValue as! AXUIElement
        guard let item = children(extras).first else {
            say("statusrect: no extras menu-bar item")
            return
        }
        guard let frame = frame(item) else {
            say("statusrect: item has no frame")
            return
        }
        say("statusrect: status item frame \(frame)")
        guard let output = ProcessInfo.processInfo.environment["WGTW_CAPTURE_DIR"],
              !output.isEmpty else { return }
        // Grow the region a little so the surrounding menu bar is visible;
        // clamp into the screen (the item's frame starts near y=0).
        let rect = CGRect(x: frame.minX - 12, y: max(0, frame.minY - 6),
                          width: frame.width + 24, height: frame.height + 12)
        guard let handle = dlopen(nil, RTLD_NOW),
              let symbol = dlsym(handle, "CGWindowListCreateImage") else { return }
        let create = unsafeBitCast(symbol, to: CreateImageFnAlias.self)
        // Screen-region capture: on-screen windows composited into the rect.
        let option = UInt32(1 << 0) // on-screen only
        let imageOptions: UInt32 = (1 << 0) | (1 << 3)
        guard let image = create(rect, option, 0, imageOptions)?.takeRetainedValue() else {
            say("statusrect: region capture failed")
            return
        }
        let representation = NSBitmapImageRep(cgImage: image)
        guard let data = representation.representation(using: .png, properties: [:]) else { return }
        let url = URL(fileURLWithPath: output).appendingPathComponent("menubar-dragon.png")
        if (try? data.write(to: url)) != nil {
            say("statusrect: wrote \(url.path)")
        }
    }

    /// Log the accessibility tree (role, title, value) to depth 7.
    private static func axDump(_ element: AXUIElement? = nil, depth: Int = 0, path: String = "") {
        let node = element ?? appElement()
        if depth > 7 { return }
        let role = string(node, kAXRoleAttribute) ?? "?"
        let title = string(node, kAXTitleAttribute) ?? ""
        let value = (attribute(node, kAXValueAttribute) as? String) ?? ""
        let description = string(node, kAXDescriptionAttribute) ?? ""
        say("ax: [\(path)] role=\(role) title='\(title)' value='\(value)' desc='\(description)'")
        for (index, child) in children(node).enumerated() where index < 30 {
            axDump(child, depth: depth + 1, path: path + "/\(index)")
        }
    }

    /// Log every app-owned on-screen window with bounds and layer.
    private static func logWindows() {
        let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? []
        let pid = Int(getpid())
        for info in list where (info[kCGWindowOwnerPID as String] as? Int) == pid {
            let bounds = info[kCGWindowBounds as String] ?? [:]
            let layer = info[kCGWindowLayer as String] ?? 0
            let id = info[kCGWindowNumber as String] ?? 0
            say("wins: window \(id) layer=\(layer) bounds=\(bounds)")
        }
    }

    /// Open the status item's menu, read its item titles (the current
    /// status), capture the open menu, then press "Open WGTW".
    private static func openMenuBarMenu() {
        say("menubar: querying the extras menu bar")
        let app = appElement()
        // SwiftUI MenuBarExtra exposes its item in the app's extras menu bar.
        guard let extrasValue = attribute(app, "AXExtrasMenuBar") else {
            say("menubar: no extras menu bar")
            return
        }
        say("menubar: extras menu bar found")
        let extras = extrasValue as! AXUIElement
        guard let item = children(extras).first else {
            say("menubar: no extras menu-bar item")
            return
        }
        say("menubar: item description=\(string(item, kAXDescriptionAttribute) ?? "—")")
        // Queued, not sync: the menu tracking blocks the main thread.
        pressOnMain(item, "status item")
        Thread.sleep(forTimeInterval: 1.2)
        // While the menu is open, read it and capture it.
        guard let menuValue = attribute(item, "AXMenu") else {
            say("menubar: no open menu found")
            return
        }
        let menu = menuValue as! AXUIElement
        let items = children(menu)
        let titles = items.compactMap { string($0, kAXTitleAttribute) }
        say("menubar: menu items \(titles)")
        menuShots()
        guard let reopen = items.first(where: { string($0, kAXTitleAttribute) == "Open WGTW" }) else {
            say("menubar: Open WGTW item missing")
            return
        }
        // Menu tracking occupies the main thread in its event-tracking run
        // loop mode, so deliver the press into that mode; the action then
        // runs on the main actor as SwiftUI requires.
        RunLoop.main.perform(inModes: [RunLoop.Mode(rawValue: "NSEventTrackingRunLoopMode")]) {
            let error = AXUIElementPerformAction(reopen, kAXPressAction as CFString)
            say("menubar: Open WGTW press error=\(error.rawValue)")
        }
        Thread.sleep(forTimeInterval: 2.5)
        menuShots()
    }
}

private typealias CreateImageFnAlias = @convention(c) (CGRect, UInt32, UInt32, UInt32) -> Unmanaged<CGImage>?
