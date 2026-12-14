#!/usr/bin/env python3
"""Isolated loopback coturn fixture for media+TURN integration; only the owned child is terminated."""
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

def accepted_result(code, expect_failure):
    return code == (1 if expect_failure else 0)

def wait_ready(proc, port, timeout=10):
    """A fresh STUN Binding transaction proves the UDP listener answers requests."""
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
                 ['--cap', '0'], ['--cap', '1201'], ['--lifetime', '4294967296'],
                 ['--port', '123junk'], ['--lifetime', '4bad'], ['--cap', '1x'],
                 ['--realm'], ['--pass'], ['--unknown', 'value']]:
        result = subprocess.run([str(probe), 'full_handshake', *args], capture_output=True, timeout=3)
        assert result.returncode == 2, (args, result.returncode)
    print('ok: unrelated failures rejected; invalid arguments rejected safely')
    return 0

def run_test(probe, build_dir, test_mode, config):
    """Run a specific test mode with the given configuration."""
    build = Path(build_dir).resolve()
    fixture = Path(tempfile.mkdtemp(prefix='fixture-', dir=build))
    
    # Reserve a fresh control port and password
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
        reserve.bind(('127.0.0.1', 0))
        port = reserve.getsockname()[1]
    password = secrets.token_urlsafe(24)
    
    client_user = config.get('user') or SERVER_USER
    client_password = config.get('pass') or password
    
    command = [TURN_SERVER, '-n', '--no-stdout-log', '--log-file', str(fixture/'turnserver.log'),
               '--listening-ip', '127.0.0.1', '--relay-ip', '127.0.0.1',
               '--listening-port', str(port), '--min-port', '49152', '--max-port', '49200',
               '--no-tcp', '--no-tls', '--no-tcp-relay', '--allow-loopback-peers',
               '--realm', REALM, '--user', f'{SERVER_USER}:{password}', '--lt-cred-mech',
               '--max-allocate-lifetime=60', '--relay-threads=0']
    
    proc = None
    probe_proc = None
    previous = signal.signal(signal.SIGTERM, interrupted)
    try:
        with (fixture/'startup.log').open('w') as output:
            proc = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
        wait_ready(proc, port)
        print(f'ok: owned coturn fixture ready on loopback port {port}', flush=True)
        
        # Build the probe command
        probe_cmd = [str(probe), test_mode, '--port', str(port), '--realm', REALM,
                     '--user', client_user, '--pass', client_password,
                     '--lifetime', str(config.get('lifetime', 60)), 
                     '--cap', str(config.get('cap', 1200))]
        
        probe_proc = subprocess.Popen(probe_cmd, cwd=str(build), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stdout, stderr = probe_proc.communicate(timeout=90)
        print(stdout, end='')
        if stderr:
            print(stderr, end='', file=sys.stderr)
        
        expect_failure = config.get('expect_failure', False)
        if not accepted_result(probe_proc.returncode, expect_failure):
            print(f'FAIL: unexpected probe outcome ({probe_proc.returncode})')
            return 1
        
        print(f'ok: {test_mode} test passed')
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f'FAIL: fixture/runtime error ({type(error).__name__}); evidence: {fixture}')
        return 1
    finally:
        terminate(probe_proc)
        terminate(proc)
        signal.signal(signal.SIGTERM, previous)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build-dir', default=str(REPO_ROOT/'build'/'005-local-media-turn'))
    parser.add_argument('--probe')
    parser.add_argument('--user')
    parser.add_argument('--pass', dest='password')
    parser.add_argument('--expect-probe-failure', action='store_true')
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--test', choices=[
        'full_handshake', 'wrong_password', 'wrong_server_pin', 'wrong_client_pin',
        'lost_final_flight', 'untrusted_traffic', 'admission_backpressure', 'shutdown'
    ])
    args = parser.parse_args()
    
    build = Path(args.build_dir).resolve()
    probe = Path(args.probe).resolve() if args.probe else build/'local_media_turn_test'
    
    if args.self_test:
        return self_test(probe)
    
    if not args.test:
        print('FAIL: --test required')
        return 1
    
    config = {
        'user': args.user,
        'pass': args.password,
        'expect_failure': args.expect_probe_failure,
    }
    
    build.mkdir(parents=True, exist_ok=True)
    return run_test(probe, build, args.test, config)

if __name__ == '__main__':
    sys.exit(main())