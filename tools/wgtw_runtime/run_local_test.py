#!/usr/bin/env python3
"""Owned loopback fixtures. No VPN, routes, user credentials or public traffic."""
import argparse
import os
from pathlib import Path
import secrets
import selectors
import signal
import socket
import struct
import subprocess
import tempfile
import time

TURN = os.environ.get('WGTW_COTURN', '/opt/homebrew/opt/coturn/bin/turnserver')
LOOP = '127.0.0.1'


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def terminate(proc):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def udp():
    # Fixture sockets must never steal a fixed WGTW port: the operator mux and
    # lane identities (39201-39439), the server media range (56671-56710) and
    # the coturn relay window (49152-49279) are reserved by these fixtures.
    # Media/relay ports overlap macOS's ephemeral range in particular.
    reserved = (*range(39201, 39460), *range(49152, 49280), *range(56671, 56731))
    while True:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((LOOP, 0))
        if s.getsockname()[1] not in reserved:
            s.setblocking(False)
            return s
        s.close()


def free_port():
    s = udp()
    port = s.getsockname()[1]
    s.close()
    return port


class Actor:
    def __init__(self, harness, name, command, preexec=None):
        self.proc = subprocess.Popen(command, cwd=harness.build, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     preexec_fn=preexec)
        self.name, self.lines, self.buffers = name, [], {}
        self.log = (harness.path / (name + '.log')).open('w')
        for stream in (self.proc.stdout, self.proc.stderr):
            os.set_blocking(stream.fileno(), False)
            self.buffers[stream] = b''
            harness.select.register(stream, selectors.EVENT_READ, self)
        harness.actors.append(self)

    def send(self, command):
        require(self.proc.poll() is None, self.name + ' exited before command')
        self.proc.stdin.write((command + '\n').encode())
        self.proc.stdin.flush()

    def has(self, prefix):
        return any(line.startswith(prefix) for line in self.lines)


class Harness:
    def __init__(self, build):
        self.build = Path(build).resolve()
        self.path = Path(tempfile.mkdtemp(prefix='fixture-', dir=self.build))
        self.select = selectors.DefaultSelector()
        self.actors, self.sockets = [], []
        self.turn = None
        self.front = self.back = None
        self.proxy_client = None
        self.turn_dials = 0
        self.blackhole = self.drop_media = False
        result = subprocess.run([str(self.build / 'runtime_test'), 'identity', str(self.path)],
                                capture_output=True, text=True, timeout=5)
        require(result.returncode == 0, 'fixture identity generation failed')
        self.fp = dict(line.split() for line in result.stdout.splitlines())
        self.client_peer, self.server_peer = udp(), udp()
        self.sockets.extend([self.client_peer, self.server_peer])
        self.client_port, self.server_port, self.media_port = free_port(), free_port(), free_port()
        self.password = secrets.token_urlsafe(24)
        self.control_port = free_port()

    def pump(self, timeout=0.03):
        for key, _ in self.select.select(timeout):
            if key.data == 'front':
                data, sender = self.front.recvfrom(8192)
                # Every front datagram is a proxied client dial toward the TURN
                # control transport; counting them proves dialing was deferred.
                self.turn_dials += 1
                if self.proxy_client is None:
                    self.proxy_client = sender
                if sender == self.proxy_client and not self.blackhole and not (self.drop_media and data and 64 <= data[0] <= 79):
                    self.back.sendto(data, (LOOP, self.control_port))
                continue
            if key.data == 'back':
                data, sender = self.back.recvfrom(8192)
                if sender == (LOOP, self.control_port) and self.proxy_client and not self.blackhole and not (self.drop_media and data and 64 <= data[0] <= 79):
                    self.front.sendto(data, self.proxy_client)
                continue
            actor, stream = key.data, key.fileobj
            try:
                data = os.read(stream.fileno(), 16384)
            except BlockingIOError:
                continue
            if not data:
                self.select.unregister(stream)
                continue
            buffer = actor.buffers[stream] + data
            require(len(buffer) <= 65536, 'child output exceeded bounded line buffer')
            while b'\n' in buffer:
                line, buffer = buffer.split(b'\n', 1)
                line = line.decode(errors='replace')
                actor.lines.append(line)
                require(len(actor.lines) <= 2048, 'excessive child output')
                actor.log.write(line + '\n')
                actor.log.flush()
            actor.buffers[stream] = buffer

    def until(self, predicate, timeout=5, message='fixture deadline exceeded'):
        deadline = time.monotonic() + timeout
        while not predicate() and time.monotonic() < deadline:
            self.pump()
        require(predicate(), message)

    def wait_line(self, actor, prefix, timeout=5):
        self.until(lambda: actor.has(prefix) or actor.proc.poll() is not None, timeout,
                   actor.name + ' did not report ' + prefix)
        require(actor.has(prefix), actor.name + ' exited without expected ' + prefix)
        return next(line for line in actor.lines if line.startswith(prefix))

    def start_turn(self, proxy=False, lifetime=60, user_quota=None, allow_loopback=True):
        # Each fixture phase owns one disposable relay; never leave the previous
        # instance running when a later phase provisions its own.
        terminate(self.turn)
        command = [TURN, '-n', '--no-cli', '--no-stdout-log', '--log-file', str(self.path / 'turnserver.log'),
                   '--listening-ip', LOOP, '--relay-ip', LOOP, '--listening-port', str(self.control_port),
                   '--min-port', '49152', '--max-port', '49279', '--no-tcp', '--no-tls', '--no-tcp-relay',
                   '--realm', 'wgtw-probe', '--lt-cred-mech',
                   '--user', 'fixture:' + self.password, '--max-allocate-lifetime=' + str(lifetime), '--relay-threads=0']
        if user_quota is not None:
            command.extend(['--user-quota', str(user_quota)])
        if allow_loopback:
            command.append('--allow-loopback-peers')
        with (self.path / 'startup.log').open('w') as log:
            self.turn = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        transaction = secrets.token_bytes(12)
        packet = struct.pack('!HHI12s', 1, 0, 0x2112A442, transaction)
        ready = udp()
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                require(self.turn.poll() is None, 'coturn exited during startup')
                ready.sendto(packet, (LOOP, self.control_port))
                time.sleep(0.04)
                try:
                    data, sender = ready.recvfrom(2048)
                except BlockingIOError:
                    continue
                if len(data) >= 20 and sender == (LOOP, self.control_port):
                    kind, size, cookie, tid = struct.unpack('!HHI12s', data[:20])
                    if kind == 0x101 and cookie == 0x2112A442 and tid == transaction and len(data) >= 20 + size:
                        break
            else:
                raise RuntimeError('coturn STUN readiness deadline')
        finally:
            ready.close()
        if proxy:
            # A new disposable relay means a new proxied dialer: forget the
            # previous phase's first-dialer endpoint or its responses would be
            # blackholed for every later process.
            self.proxy_client = None
            self.front, self.back = udp(), udp()
            self.sockets.extend([self.front, self.back])
            self.select.register(self.front, selectors.EVENT_READ, 'front')
            self.select.register(self.back, selectors.EVENT_READ, 'back')
        return self.front.getsockname()[1] if proxy else self.control_port

    def config(self, role, control=3478, lifetime=60, wrong_pin=False):
        common = {'cert_pem_path': str(self.path / (role + '_cert.pem')),
                  'key_pem_path': str(self.path / (role + '_key.pem')),
                  'peer_fingerprint': self.fp['wrong' if wrong_pin else ('server' if role == 'client' else 'client')],
                  'local_bind_port': self.client_port if role == 'client' else self.server_port,
                  'wg_peer_port': (self.client_peer if role == 'client' else self.server_peer).getsockname()[1]}
        if role == 'client':
            common.update(turn_host=LOOP, turn_port=control, turn_username='fixture', turn_password=self.password,
                          allocate_lifetime=lifetime, server_media_address=LOOP, server_media_port=self.media_port)
        else:
            common.update(server_media_bind_address=LOOP, server_media_bind_port=self.media_port,
                          expected_relay_address=LOOP, expected_relay_port=1)
        return common

    def write_config(self, role, values):
        path = self.path / (role + '.cfg')
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as out:
            for key, value in values.items():
                out.write(f'{key}={value}\n')
        path.chmod(0o600)
        return path

    def launch(self, role, config):
        return Actor(self, role, [str(self.build / 'wgtw_runtime'), role, '--config', str(config)])

    def pair(self, mode, lifetime=60, start=True):
        control = self.start_turn(proxy=mode in ('relay_loss', 'shutdown_handshake'), lifetime=lifetime)
        cc = self.config('client', control, lifetime, mode == 'wrong_server_pin')
        client = self.launch('client', self.write_config('client', cc))
        ready = self.wait_line(client, 'relay_ready ')
        _, ip, port = ready.split()
        self.allocated_at = time.monotonic()
        self.initial_lifetime = int(self.status(client)['granted'])
        sc = self.config('server', wrong_pin=mode == 'wrong_client_pin')
        sc.update(expected_relay_address=ip, expected_relay_port=int(port))
        server = self.launch('server', self.write_config('server', sc))
        self.wait_line(server, 'listening')
        if start:
            client.send('start')
        return client, server

    def status(self, actor, predicate=lambda stats: True, timeout=3):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            offset = len(actor.lines)
            actor.send('status')
            self.until(lambda: any(x.startswith('status ') for x in actor.lines[offset:]), 1,
                       actor.name + ' status missing')
            line = next(x for x in reversed(actor.lines) if x.startswith('status '))
            fields = dict(part.split('=', 1) for part in line.split()[1:])
            if predicate(fields):
                return fields
            self.pump(0.05)
        raise RuntimeError('status condition deadline')

    def no_delivery(self, duration=0.12):
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            self.pump(0.02)
            for peer in (self.client_peer, self.server_peer):
                try:
                    peer.recvfrom(2048)
                except (BlockingIOError, ConnectionRefusedError):
                    continue
                raise RuntimeError('unexpected application delivery')

    def exchange(self, seed=31):
        for size in (1, 2, 1178):
            for source, target, destination, expected, value in (
                (self.client_peer, self.server_peer, self.client_port, self.server_port, seed),
                (self.server_peer, self.client_peer, self.server_port, self.client_port, seed + 7)):
                payload = bytes((i * 17 + value) & 255 for i in range(size))
                source.sendto(payload, (LOOP, destination))
                found = []
                def receive():
                    try:
                        found.append(target.recvfrom(2048))
                    except BlockingIOError:
                        pass
                    return bool(found)
                self.until(receive, 3, 'exact UDP payload delivery deadline')
                require(found[0] == (payload, (LOOP, expected)), 'payload bytes or stable source endpoint mismatch')

    def finish(self, actor, failed=False):
        self.until(lambda: actor.proc.poll() is not None, 22, actor.name + ' shutdown deadline')
        # Drain all available stdout/stderr before checking the final marker.
        for _ in range(4):
            self.pump(0.01)
        require(actor.has('closed drained=1 '), actor.name + ' did not prove callback drainage')
        require(actor.proc.returncode == (3 if failed else 0), actor.name + ' unexpected exit status')

    def stop_pair(self, client, server):
        for actor in (client, server):
            if actor.proc.poll() is None:
                actor.send('stop')
        for actor in (client, server):
            self.finish(actor, failed=actor.has('failed '))

    def close(self):
        for actor in self.actors:
            terminate(actor.proc)
            for stream in (actor.proc.stdin, actor.proc.stdout, actor.proc.stderr):
                if stream:
                    stream.close()
            actor.log.close()
        terminate(self.turn)
        self.select.close()
        for s in self.sockets:
            s.close()


def config_checks(h):
    cfg = h.config('client')
    valid = ''.join(f'{k}={v}\n' for k, v in cfg.items())
    path = h.path / 'invalid.cfg'
    cases = [valid + 'unknown=secret-canary\n', valid + 'turn_port=3\n',
             valid.replace('local_bind_port=', 'foreign_role='),
             valid.replace('peer_fingerprint=' + cfg['peer_fingerprint'], 'peer_fingerprint=xyz'),
             valid.replace('turn_port=3478', 'turn_port=65536'),
             valid.replace('turn_port=3478', 'turn_port=12junk'),
             valid.replace('turn_port=3478', 'turn_port=-1'),
             valid.replace('turn_port=3478', 'turn_port=0'),
             valid.replace('turn_host=127.0.0.1', 'turn_host=0.0.0.0'),
             valid + 'expected_relay_port=1\n',
             valid.replace('allocate_lifetime=60', 'allocate_lifetime=4294967296'),
             valid.replace('turn_username=fixture\n', ''), valid + 'missing-equal\n']
    for text in cases:
        path.write_text(text)
        path.chmod(0o600)
        result = subprocess.run([str(h.build / 'wgtw_runtime'), 'client', '--config', str(path)],
                                capture_output=True, text=True, timeout=3)
        require(result.returncode == 2 and 'config_error code=' in result.stderr, 'actual config parser did not reject malformed input')
        require(h.password not in result.stdout + result.stderr and 'secret-canary' not in result.stdout + result.stderr,
                'config diagnostic exposed values')
    path.write_text(valid)
    path.chmod(0o644)
    result = subprocess.run([str(h.build / 'wgtw_runtime'), 'client', '--config', str(path)], capture_output=True, text=True, timeout=3)
    require(result.returncode == 2, 'loose credential file accepted')
    for kind in ('mismatch', 'loose_key'):
        altered = dict(cfg)
        if kind == 'mismatch':
            altered['key_pem_path'] = str(h.path / 'server_key.pem')
        else:
            (h.path / 'client_key.pem').chmod(0o644)
        actor = h.launch('client', h.write_config('client', altered))
        h.wait_line(actor, 'failed category=configuration ')
        h.finish(actor, failed=True)
        (h.path / 'client_key.pem').chmod(0o600)
    print('ok: actual CLI parser, numeric/role/duplicate/pin checks, file permissions and cert/key mismatch')


def run(h, mode):
    if mode in ('relay_first', 'relay_first_denied'):
        control = h.start_turn()
        sc = h.config('server');sc['relay_first']='on'
        sc.pop('expected_relay_address');sc.pop('expected_relay_port')
        # Exercise the deployment shape: external listener, no legacy relay endpoint.
        external = h.config('server')
        external.update(network_mode='external', relay_first='on',
                        server_media_bind_address='0.0.0.0',
                        server_media_bind_port=free_port(),
                        local_bind_port=free_port(), wg_peer_port=free_port())
        external.pop('expected_relay_address');external.pop('expected_relay_port')
        external_server = h.launch('server', h.write_config('server-external', external))
        h.wait_line(external_server, 'listening')
        external_server.send('stop')
        h.finish(external_server)
        server=h.launch('server',h.write_config('server',sc))
        h.wait_line(server,'listening')
        if mode == 'relay_first':
            wrong=h.config('client',control,wrong_pin=True);wrong['relay_first']='on'
            bad=h.launch('client',h.write_config('client',wrong))
            h.wait_line(bad,'failed category=media_identity',20);h.finish(bad,failed=True)
            h.until(lambda:server.lines.count('listening')>=2,15,'listener did not recover rejected identity')
        cc=h.config('client',control);cc['relay_first']='on'
        guard = None
        if mode == 'relay_first_denied':
            import sys
            require(sys.platform == 'darwin', 'macOS process guard unavailable; do not claim isolation')
            guard = h.build / 'deny_direct.dylib'
            source = Path(__file__).resolve().parents[2] / 'research/wgtw-lab/deny_direct.c'
            subprocess.run(['cc', '-dynamiclib', str(source), '-o', str(guard)], check=True)
            os.environ['DYLD_INSERT_LIBRARIES'] = str(guard.resolve())
            os.environ['WGTW_TEST_DENY_PORT'] = str(h.media_port)
            probe=subprocess.run([str(h.build/'runtime_test'),'direct_probe',str(h.media_port)],capture_output=True,text=True)
            require(probe.returncode==0 and 'direct_denied' in probe.stdout,'direct-block guard did not enforce denial')
        client=h.launch('client',h.write_config('client',cc))
        if guard:
            os.environ.pop('DYLD_INSERT_LIBRARIES');os.environ.pop('WGTW_TEST_DENY_PORT')
        h.wait_line(client,'media_ready',20);h.wait_line(server,'media_ready',20)
        h.exchange()
        # An unrelated endpoint cannot steal the admitted peer or close the listener.
        intruder=udp()
        try:
            intruder.sendto(b'\xffWGTW\x01\x03\x00',(LOOP,h.media_port))
            h.status(server,lambda x:int(x['media_unknown'])>=1)
        finally:intruder.close()
        h.exchange(45)
        offset=len(server.lines)
        client.proc.kill();h.until(lambda:client.proc.poll() is not None,3)
        # The killed client cannot deliver CLOSE; expiry must reopen the listener.
        h.until(lambda:any(x=='listening' for x in server.lines[offset:]),40,
                'persistent listener did not expire departed client')
        require(server.proc.poll() is None,'listener exited with session')
        if guard:
            os.environ['DYLD_INSERT_LIBRARIES']=str(guard.resolve());os.environ['WGTW_TEST_DENY_PORT']=str(h.media_port)
        client2=h.launch('client',h.write_config('client',cc))
        if guard:
            os.environ.pop('DYLD_INSERT_LIBRARIES');os.environ.pop('WGTW_TEST_DENY_PORT')
        h.wait_line(client2,'media_ready',20)
        h.exchange(67)
        client2.send('stop');server.send('stop');h.finish(client2);h.finish(server)
        print('ok: relay-first unknown endpoint admission, exact bytes, untrusted close rejection, expiry and fresh relayed reconnect')
        return
    if mode == 'config_parsing':
        config_checks(h)
        return
    if mode == 'wrong_password':
        control = h.start_turn()
        cfg = h.config('client', control)
        cfg['turn_password'] = 'intentionally-wrong'
        client = h.launch('client', h.write_config('client', cfg))
        line = h.wait_line(client, 'failed category=turn_allocation ')
        require(line.split('code=')[-1] in ('401', '441'), 'unrelated failure mistaken for auth rejection')
        require(not client.has('relay_ready '), 'bad password yielded allocation')
        h.no_delivery()
        h.finish(client, failed=True)
        print('ok: precise allocation-auth rejection; no application delivery')
        return
    if mode == 'shutdown_pending':
        control = h.start_turn()
        cp = h.write_config('client', h.config('client', control))
        sp = h.write_config('server', h.config('server'))
        actor = Actor(h, 'pending', [str(h.build / 'runtime_test'), 'controller_pending', str(cp), str(sp)])
        h.until(lambda: actor.proc.poll() is not None, 40)
        for _ in range(4):
            h.pump(0.01)
        require(actor.proc.returncode == 0 and actor.has('ok: controller closed with actual UDP write pending;'),
                'deterministic controller pending-write shutdown failed')
        return
    lifetime = 8 if mode == 'renewal' else 4 if mode == 'relay_loss' else 60
    client, server = h.pair(mode, lifetime, start=False)
    if mode in ('basic_handshake', 'admission'):
        h.client_peer.sendto(b'pre-ready', (LOOP, h.client_port))
        h.status(client, lambda s: int(s['pre_ready']) >= 1)
        h.no_delivery()
    if mode == 'shutdown_handshake':
        h.drop_media = True
        client.send('start')
        h.status(client, lambda s: int(s['writes_started']) >= 1 and int(s['received']) == 0)
        require(not client.has('media_ready'), 'shutdown case was already authenticated')
        client.proc.send_signal(signal.SIGTERM)
        client.proc.send_signal(signal.SIGTERM)
        server.send('stop')
        h.finish(client)
        h.finish(server)
        print('ok: actual unfinished handshake and pending receives; repeated signal, drainage')
        return
    client.send('start')
    if mode in ('wrong_server_pin', 'wrong_client_pin'):
        intended = client if mode == 'wrong_server_pin' else server
        h.wait_line(intended, 'failed category=media_identity ')
        h.no_delivery()
        h.stop_pair(client, server)
        return
    h.wait_line(client, 'media_ready')
    h.wait_line(server, 'media_ready')
    h.no_delivery()
    h.exchange()
    if mode == 'renewal':
        require(h.initial_lifetime == 8, 'fixture did not grant initial eight-second lifetime')
        old_expiry = h.allocated_at + h.initial_lifetime + 0.3
        while time.monotonic() < old_expiry:
            h.pump(0.05)
        stats = h.status(client, lambda s: int(s['refreshes']) >= 1)
        # A server can grant a different lifetime on refresh. Prove the initial
        # lease expired, then require an actual positive renewal and live media.
        require(stats['state'] == 'running' and int(stats['granted']) > 0, 'renewal did not preserve live session')
        h.exchange(81)
        require(sum(line == 'media_ready' for line in client.lines) == 1, 'normal refresh recreated media session')
        print('ok: automatic renewal confirmed; initial_lifetime=8 renewed_lifetime=' + stats['granted'] + '; exact traffic beyond original expiry')
    elif mode == 'relay_loss':
        require(h.initial_lifetime == 4, 'fixture did not grant initial four-second lifetime')
        h.blackhole = True
        h.wait_line(client, 'failed category=turn_expiry ', timeout=8)
        h.client_peer.sendto(b'after-expiry', (LOOP, h.client_port))
        h.no_delivery()
        h.finish(client, failed=True)
        server.send('stop')
        h.finish(server)
        print('ok: actual relay-path blackhole, allocation expiry, no bypass, bounded cleanup')
        return
    elif mode == 'admission':
        other = udp()
        try:
            other.sendto(b'unknown', (LOOP, h.client_port))
            h.status(client, lambda s: int(s['local_unknown']) >= 1)
            h.client_peer.sendto(b'x' * 1179, (LOOP, h.client_port))
            h.client_peer.sendto(b'', (LOOP, h.client_port))
            h.status(client, lambda s: int(s['local_oversize']) >= 1 and int(s['local_empty']) >= 1)
            h.no_delivery()
            h.exchange(91)
        finally:
            other.close()
    elif mode == 'eof_shutdown':
        client.proc.stdin.close()
        server.proc.stdin.close()
        h.finish(client)
        h.finish(server)
        print('ok: EOF closes actual processes and drains owned work')
        return
    h.stop_pair(client, server)
    print('ok: actual separate CLI processes; exact 1/2/1178-byte UDP payloads both directions')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('--test', required=True)
    args = parser.parse_args()
    h = None
    previous = signal.signal(signal.SIGTERM, lambda signum, frame: (_ for _ in ()).throw(SystemExit(128 + signum)))
    try:
        h = Harness(args.build_dir)
        run(h, args.test)
        print('PASS:', args.test)
        return 0
    except Exception as error:
        print('FAIL:', str(error))
        if h:
            print('evidence:', h.path)
            for actor in h.actors:
                for line in actor.lines[-6:]:
                    print(actor.name + ':', line)
        return 1
    finally:
        if h:
            h.close()
        signal.signal(signal.SIGTERM, previous)


if __name__ == '__main__':
    raise SystemExit(main())
