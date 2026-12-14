"""Exercise the actual installer layout without root, launchd, or VPN access."""

import json
import os
from pathlib import Path
import plistlib
import socket
import stat
import subprocess
import sys
import tempfile
import time


def check_mode(path, expected):
    actual = stat.S_IMODE(path.stat().st_mode)
    assert actual == expected, (path.name, oct(actual), oct(expected))


def main():
    helper, fixture_wireguard = map(Path, sys.argv[1:])
    installer = Path(__file__).with_name("install_helper.sh")
    with tempfile.TemporaryDirectory(prefix="wgtw-install-test.", dir="/private/tmp") as tmp:
        base = Path(tmp) / "app"
        subprocess.run(["/bin/zsh", installer, "--stage", base, helper, fixture_wireguard],
                       check=True, timeout=10)
        state = base / "private"
        daemon = state / "bin/wgtw_mac_helper"
        config = state / "helper.json"
        endpoint = base / "helper.sock"
        for path, mode in (
            (base, 0o755), (state, 0o700), (state / "bin", 0o700),
            (state / "run", 0o700), (state / "keys", 0o700),
            (daemon, 0o700), (state / "bin/wgtw-wireguard", 0o700), (config, 0o600),
        ):
            check_mode(path, mode)
        plist = plistlib.loads((base / "net.wgtw.helper.plist").read_bytes())
        assert plist["ProgramArguments"] == [str(daemon), "--config", str(config)]

        with subprocess.Popen([daemon, "--test-config", config], stderr=subprocess.PIPE) as process:
            try:
                deadline = time.monotonic() + 5
                while not endpoint.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert process.poll() is None, process.stderr.read().decode()
                assert endpoint.is_socket()
                check_mode(endpoint, 0o600)
                assert endpoint.stat().st_uid == os.getuid()
                with socket.socket(socket.AF_UNIX) as client:
                    client.settimeout(2)
                    client.connect(str(endpoint))
                    client.sendall(b"status\n")
                    with client.makefile("rb") as response:
                        assert json.loads(response.readline(4096)) == {"state": "idle"}
            finally:
                if process.poll() is None:
                    process.terminate()
                process.wait(timeout=5)


if __name__ == "__main__":
    main()
