#!/usr/bin/env python3
"""Isolated loopback coturn fixture; only the owned child is terminated."""
import argparse
import secrets
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
TURN_SERVER = '/opt/homebrew/opt/coturn/bin/turnserver'
SERVER_USER = 'wgtw-probe-user'
REALM = 'wgtw-probe'


def accepted_result(code, negative):
    return code == (1 if negative else 0)


def wait_ready(proc, port, timeout=5):
    # A fresh STUN Binding transaction proves the UDP listener answers requests.
    transaction = secrets.token_bytes(12)
    packet = struct.pack('!HHI12s', 1, 0, 0x2112A442, transaction)
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1', 0))
        sock.settimeout(0.1)
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f'coturn exited during startup ({proc.returncode})')
            sock.sendto(packet, ('127.0.0.1', port))
            try:
                data, sender = sock.recvfrom(2048)
            except socket.timeout:
                continue
            if sender == ('127.0.0.1', port) and len(data) >= 20:
                kind, size, cookie, received = struct.unpack('!HHI12s', data[:20])
                if kind == 0x101 and cookie == 0x2112A442 and received == transaction and len(data) >= 20+size:
                    return
    raise RuntimeError('coturn did not answer its local readiness transaction')


def terminate(proc):
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def interrupted(signum, frame):
    raise SystemExit(128 + signum)


def self_test(probe):
    expected = {0: (True, False), 1: (False, True), 2: (False, False),
                3: (False, False), 124: (False, False), -11: (False, False)}
    for code, outcomes in expected.items():
        assert (accepted_result(code, False), accepted_result(code, True)) == outcomes
    for args in [['--port', '65536'], ['--port', '-1'], ['--port', 'bad'],
                 ['--cap', '0'], ['--cap', '65508'], ['--lifetime', '4294967296'],
                 ['--realm'], ['--pass'], ['--unknown', 'value']]:
        result = subprocess.run([str(probe), *args], capture_output=True, timeout=3)
        assert result.returncode == 2, (args, result.returncode)
    print('ok: unrelated failures rejected; invalid arguments rejected safely')
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build-dir', default=str(REPO_ROOT/'build'/'003-local-turn'))
    parser.add_argument('--probe')
    parser.add_argument('--user')
    parser.add_argument('--pass', dest='password')
    parser.add_argument('--expect-probe-failure', action='store_true')
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    build = Path(args.build_dir).resolve()
    probe = Path(args.probe).resolve() if args.probe else build/'local_turn_probe'
    if args.self_test:
        return self_test(probe)
    build.mkdir(parents=True, exist_ok=True)
    fixture = Path(tempfile.mkdtemp(prefix='fixture-', dir=build))
    # A fresh control port and password prevent accidentally using an older fixture.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
        reserve.bind(('127.0.0.1', 0))
        port = reserve.getsockname()[1]
    password = secrets.token_urlsafe(24)
    client_user = args.user if args.user is not None else SERVER_USER
    client_password = args.password if args.password is not None else password
    command = [TURN_SERVER, '-n', '--no-stdout-log', '--log-file', str(fixture/'turnserver.log'),
               '--listening-ip', '127.0.0.1', '--relay-ip', '127.0.0.1',
               '--listening-port', str(port), '--min-port', '49152', '--max-port', '49200',
               '--no-tcp', '--no-tls', '--no-tcp-relay', '--allow-loopback-peers',
               '--realm', REALM, '--user', f'{SERVER_USER}:{password}', '--lt-cred-mech',
               '--max-allocate-lifetime=60', '--relay-threads=0']
    proc = None
    previous = signal.signal(signal.SIGTERM, interrupted)
    try:
        with (fixture/'startup.log').open('w') as output:
            proc = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
        wait_ready(proc, port)
        print(f'ok: owned coturn fixture ready on loopback port {port}', flush=True)
        result = subprocess.run([str(probe), '--port', str(port), '--realm', REALM,
                                 '--user', client_user, '--pass', client_password,
                                 '--lifetime', '60', '--cap', '1200'],
                                cwd=build, capture_output=True, text=True, timeout=90)
        print(result.stdout, end='')
        if result.stderr:
            print(result.stderr, end='', file=sys.stderr)
        if not accepted_result(result.returncode, args.expect_probe_failure):
            print(f'FAIL: unexpected probe outcome ({result.returncode})')
            return 1
        print('ok: explicit auth rejection observed' if args.expect_probe_failure else 'ok: local relay test passed')
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f'FAIL: fixture/runtime error: {error}; evidence: {fixture}')
        return 1
    finally:
        terminate(proc)
        signal.signal(signal.SIGTERM, previous)


if __name__ == '__main__':
    sys.exit(main())
