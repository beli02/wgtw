# WGTW Mac app — setup runbook

One administrator approval installs a local launchd helper; after that,
Connect → Disconnect → Connect from the native Mac window needs no password
prompts. The app, the native operator and the relay transport run as the
logged-in user; only the WireGuard interface activation runs as root, through
the helper, with digest-bound staging validation.

Installing the helper and activating the VPN are privileged actions. Run them
only when you are ready to confirm the administrator prompt.

## Profile and connection

The app expects an operator directory with a private `client/client.cfg`,
a private `client/wireguard.json`, and the `wgtw_runtime`,
`wgtw_shared_runtime`, and `wgtw-wireguard` executables in `client/`. The
config references the Mac certificate and key, pinned VPS certificate
fingerprint, VPS media endpoint, and the private invite file. Set the base
media port to 56671 on the 60-listener deployment; the operator assigns the
succeeding ports for the selected hooks. Prepare these files outside the
release path and import the operator directory in **Profiles & Relay**. The
app bundles the native Mac operator. The installer command below sets up the
helper separately.

Full **Connect** requires a direct IPv4 default route. After the first
successful connection, exercise **Disconnect**, then choose the next hook
count and reconnect. Check the hook count after each connection. A successful
public IPv4 check can occur while some hooks are still recovering.

## What installation and rollback change

Run `sudo tools/wgtw_mac_app/install_helper.sh HELPER WIREGUARD` once.
The installer uses a dedicated root-owned directory,
`/Library/Application Support/WGTWMacApp` (0755). The approved user can
traverse that directory to reach `helper.sock` (0600, owned by that user).
The `private` subdirectory and its bin, run and key directories are root-only
(0700), as are the two executables. The config is root-only (0600) and
contains the approved UID, private state path and socket path.
The installer writes and loads `/Library/LaunchDaemons/net.wgtw.helper.plist`
and checks that the daemon created a socket with the expected owner and mode.

Disconnect in the app before running `sudo tools/wgtw_mac_app/uninstall_helper.sh`.
Uninstall unloads the daemon and removes its dedicated plist and directory.
User-owned profiles are independent. Keep any command-line tunnel
disconnected while exercising app mode.

## Local checks (fake privileged backend)

- `mac_helper_protocol` (CTest): request validation, authorized activation
  in test mode, status query, digest-mismatch rejection, rogue manifest
  path rejection, duplicate activation under the held setup lock,
  unauthorized-caller rejection, fake-helper error/timeout/garbage modes
  driving the operator client's failure handling.
- `mac_app_controller` (CTest): app-side controller start, stop, reconnect,
  duplicate-request rejection, failed-start cleanup, invalid inputs —
  against a fake operator with the same record protocol.
- The operator's own suite (help, self-test) and the admin CLI's
  unprivileged rejection continue to pass.

## Run steps

1. Build the native binaries, then
   `tools/wgtw_mac_app/build_wgtw_app.sh /tmp/wgtw-app-dist NATIVE/wgtw_mac_operator`.
2. Prepare the local relay fixtures (disposable coturn, relay-first WGTW
   server, probe peer), plus the operator directory with the client profile.
   Import it from **Profiles & Relay** after opening the app.
3. Install the helper with the command above. Expected: one administrator
   prompt; daemon running (`launchctl print system/net.wgtw.helper`, socket
   present).
4. Open the staged `WGTW.app`. Press Connect:
   - no password prompt appears; the record trail shows the operator
     staging → helper activation (`Mac interface active. Checking the
     tunnel.`) → probe transfer;
   - window status reaches Connected.
5. Real traffic: the operator's built-in tunnel probe (exact 64 KiB hashed
   transfer + ping through the interface) must report PASS; with the local
   relay fixture this is the "real traffic through the local VPN fixture"
   check.
6. Press Disconnect: status returns to Idle; the interface is gone
   (`ifconfig | grep utun` shows no leased interface; the lease stop flag
   drove cleanup). Press Connect again: must reach Connected with NO prompt.
7. Uninstall: `uninstall_helper.sh`; verify the dedicated directory and
   plist are gone and a subsequent app Connect fails cleanly with the
   helper-missing failure (no osascript fallback in app mode).
8. Leave nothing running: daemon bootout confirmed, fixtures stopped.
