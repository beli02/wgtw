#!/usr/bin/env python3
"""Owned IPv4 loopback TLS fixture. No VK, system config or credential access."""
import argparse
import http.server
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
import urllib.parse

CAP = 64 * 1024
STAGES = ["/method/auth.getAnonymToken", "/method/messages.getCallPreview",
          "/method/messages.getAnonymCallToken", "/fb.do", "/fb.do"]
REPLIES = [
    {"response": {"token": "anonym.+/&=?%"}},
    {"response": {"user_id": -9007199254740993, "secret": "preview+/&=%"}},
    {"response": {"token": "call+/&=%"}},
    {"session_key": "session+/&=%"},
    {"turn_server": {"username": "2147483647:fixture", "credential": "fixture-pass+/=&", "urls": [
        "turn:203.0.113.42:3478?transport=udp", "turn:203.0.113.42:3478?transport=tcp",
        "turns:relay.okcdn.ru?transport=tcp"]}},
]


def certificates(directory, wrong_host, untrusted):
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("fixture needs an existing openssl executable")

    def command(*args):
        subprocess.run([openssl, *args], cwd=directory, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)

    for name in (["root", "other"] if untrusted else ["root"]):
        command("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", f"/CN=WGTW disposable {name}", "-keyout", f"{name}.key", "-out", f"{name}.pem")
    command("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=WGTW disposable server",
            "-keyout", "server.key", "-out", "server.csr")
    # The WorkSpace guest stages present a third reviewed provider host.
    sans = ("DNS:wrong.example" if wrong_host else
            "DNS:api.vk.me,DNS:calls.okcdn.ru,DNS:u.myteam.vmailru.net")
    (directory / "extensions").write_text(
        f"subjectAltName={sans}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
    command("x509", "-req", "-in", "server.csr", "-CA", "root.pem", "-CAkey", "root.key",
            "-CAcreateserial", "-days", "1", "-extfile", "extensions", "-out", "server.pem")
    for path in directory.iterdir():
        path.chmod(0o600)
    return directory / ("other.pem" if untrusted else "root.pem")


class Fixture(http.server.ThreadingHTTPServer):
    daemon_threads = False
    block_on_close = True


class Handler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(3)

    def log_message(self, *_):
        pass

    def do_POST(self):
        server = self.server
        with server.lock:
            index = server.requests
            server.requests += 1
        try:
            assert index < 5
            # No sensitive query text, foreign host, implicit UA impersonation,
            # wrong route, duplicate fields, missing body, or unbounded input.
            assert self.path == STAGES[index if server.scenario == "exchange" else 0]
            expected_host = "api.vk.me" if index < 3 else "calls.okcdn.ru"
            assert self.headers["Host"] == expected_host
            assert self.headers["User-Agent"] == "WGTW/0.1"
            assert self.headers["Content-Type"] == "application/x-www-form-urlencoded"
            count = int(self.headers["Content-Length"])
            assert 0 < count <= 32768
            body = self.rfile.read(count).decode("ascii")
            fields = urllib.parse.parse_qs(body, keep_blank_values=True, strict_parsing=True)
            assert all(len(value) == 1 for value in fields.values())
            fields = {key: value[0] for key, value in fields.items()}
            common = {"v": "5.276", "device_id": "11111111-1111-4111-8111-111111111111",
                      "lang": "en", "link": "https://vk.ru/call/join/fixture_ABC-123"}
            expected = [
                dict(common, client_id="8093730", anonymName="WGTW"),
                dict(common, anonymous_token="anonym.+/&=?%", extended="1", fields="first_name,last_name,photo_200"),
                dict(common, anonymous_token="anonym.+/&=?%", name="WGTW", user_id="-9007199254740993", secret="preview+/&=%"),
                {"method": "auth.anonymLogin", "format": "JSON", "application_key": "CGMMEJLGDIHBABABA",
                 "session_data": '{"client_version":"1.0.1","device_id":"22222222-2222-4222-8222-222222222222","version":2}'},
                {"method": "vchat.joinConversationByLink", "format": "JSON", "application_key": "CGMMEJLGDIHBABABA",
                 "joinLink": "fixture_ABC-123", "isVideo": "false", "protocolVersion": "5",
                 "anonymToken": "call+/&=%", "session_key": "session+/&=%"},
            ]
            assert fields == expected[index if server.scenario == "exchange" else 0]
            scenario = server.scenario
            if scenario == "disconnect":
                self.close_connection = True
                return
            payload = json.dumps(REPLIES[index]).encode()
            self.send_response(302 if scenario == "redirect" else 403 if scenario == "rejected" else 200)
            if scenario == "redirect":
                self.send_header("Location", "https://api.vk.me/method/auth.getAnonymToken")
            if scenario == "headers":
                self.send_header("X-Fixture-Padding", "x" * 17000)
            if scenario == "oversize":
                payload = b"x" * (CAP + 1)
            if scenario in {"timeout", "cancel"}:
                payload = b"x" * 1000
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            if scenario in {"timeout", "cancel"}:
                for byte in payload:
                    if server.finished.wait(0.1):
                        break
                    self.wfile.write(bytes([byte]))
                    self.wfile.flush()
            else:
                self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass  # Expected for caps, TLS failures, deadline and cancellation.
        except Exception:
            # Keep fixture errors sanitized; do not print a request or body.
            server.errors.append("fixture request assertion failed")
            self.close_connection = True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--scenario", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="wgtw-provision-tls-") as tmp:
        directory = Path(tmp)
        ca = certificates(directory, args.scenario == "wrong_host", args.scenario == "untrusted")
        server = Fixture(("127.0.0.1", 0), Handler)
        server.scenario, server.requests, server.errors = args.scenario, 0, []
        server.lock, server.finished = threading.Lock(), threading.Event()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(directory / "server.pem", directory / "server.key")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            env = dict(os.environ)
            # If production accidentally inherits proxies, this makes the test
            # fail without contacting an external proxy.
            for key in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
                env[key] = "http://127.0.0.1:1"
            env["NO_PROXY"] = env["no_proxy"] = ""
            result = subprocess.run([args.binary, args.scenario, str(server.server_port), str(ca)],
                                    text=True, capture_output=True, timeout=8, env=env)
            print(result.stdout, end="")
            print(result.stderr, end="")
            if result.returncode:
                raise RuntimeError("HTTPS test process failed")
            expected_count = 0 if args.scenario in {"wrong_host", "untrusted"} else 5 if args.scenario == "exchange" else 1
            if server.requests != expected_count or server.errors:
                raise RuntimeError("HTTPS fixture count/assertion failed")
        finally:
            server.finished.set()
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)
            if worker.is_alive():
                raise RuntimeError("fixture did not drain")


if __name__ == "__main__":
    main()
