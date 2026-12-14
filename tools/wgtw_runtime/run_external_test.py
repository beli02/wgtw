#!/usr/bin/env python3
"""Exercise external-mode policy over loopback only; no interface/route changes."""
import argparse
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import time
from run_local_test import Harness, LOOP, require, udp, run as old_run
from run_bootstrap_test import Https, run as bootstrap_run, no_leaks


class RecordingSocket:
    def __init__(self, raw):
        self.raw, self.frames, self.controls = raw, [], []
        self.transform = None

    def __getattr__(self, name):
        return getattr(self.raw, name)

    def recvfrom(self, size):
        packet, source = self.raw.recvfrom(size)
        if packet and 64 <= packet[0] <= 79:
            self.frames.append(packet)
            self.frames = self.frames[-32:]
        elif packet and packet[0] <= 3:
            self.controls.append(packet)
            self.controls = self.controls[-32:]
        if self.transform:
            packet = self.transform(packet)
            if packet is None:
                raise BlockingIOError
        return packet, source


class ExternalHarness(Harness):
    def config(self, *args, **kwargs):
        config = super().config(*args, **kwargs)
        config['network_mode'] = 'external'
        if args[0] == 'client':
            config['turn_bind_address'] = LOOP
        return config

    def pump(self, timeout=0.03):
        try:
            super().pump(timeout)
        except BlockingIOError:
            pass  # A deliberately consumed/dropped proxy packet, not a timer.


def pair(h, start=False, wrong_pin=False):
    control = h.start_turn(proxy=True)
    h.front, h.back = RecordingSocket(h.front), RecordingSocket(h.back)
    config = h.config('client', control, wrong_pin=wrong_pin)
    client = h.launch('client', h.write_config('client', config))
    _, ip, port = h.wait_line(client, 'relay_ready ').split()
    config = h.config('server')
    config.update(expected_relay_address=ip, expected_relay_port=int(port))
    server = h.launch('server', h.write_config('server', config))
    h.wait_line(server, 'listening')
    if start:
        client.send('start')
    return client, server


def ready(h, client, server):
    h.wait_line(client, 'media_ready')
    h.wait_line(server, 'media_ready')
    stats = h.status(server)
    require(int(stats['cookie_issued']) >= 1 and int(stats['cookie_verified']) >= 1, 'external server omitted actual cookie exchange')


def ingress(h, client, server):
    h.exchange()
    before = h.status(client)
    channel = int(before['channel'])
    require(0x4000 <= channel <= 0x4fff and h.proxy_client is not None, 'confirmed real channel missing')
    require(h.back.frames and h.front.controls, 'proxy did not observe real return/control frames')
    packet = h.back.frames[-1]
    other = udp()
    try:
        other.sendto(packet, h.proxy_client)
        h.status(client, lambda s: int(s['outer_source']) > int(before['outer_source']))
    finally:
        other.close()
    request = h.front.controls[-1]
    request_type = struct.unpack('!H', request[:2])[0]
    fake_success = struct.pack('!HH', request_type | 0x0100, 0) + request[4:20]
    invalid_attr = bytearray(fake_success + struct.pack('!HH', 8, 500))
    invalid_attr[2:4] = struct.pack('!H', 4)
    small = b'\x80' + b'x' * 22
    frames = [b'', b'\x40', struct.pack('!HH', channel ^ 1, len(small)) + small,
              struct.pack('!HH', channel, len(small)+1) + small,
              struct.pack('!HH', channel, len(small)) + small + b'xx',
              struct.pack('!HH', 0x543a, len(small)) + small,
              fake_success, bytes(invalid_attr), b'x' * 5000]
    before = h.status(client)
    for frame in frames:
        h.front.sendto(frame, h.proxy_client)
    h.status(client, lambda s: int(s['turn_frame']) >= int(before['turn_frame']) + len(frames))
    # Known old transaction + malformed HMAC reaches native verification, which
    # must leave the current authenticated session intact.
    bad_integrity = bytearray(fake_success + struct.pack('!HH', 8, 20) + bytes(20))
    bad_integrity[2:4] = struct.pack('!H', 24)
    h.front.sendto(bad_integrity, h.proxy_client)
    h.no_delivery()
    require(h.status(client)['state'] == 'running', 'malformed input changed active session')
    # A structurally valid Data indication from the trusted TURN socket still
    # cannot select another application peer, even with genuine SRTP bytes.
    body = packet[4:4+struct.unpack('!H', packet[2:4])[0]]
    wrong_port = h.media_port+1 if h.media_port < 65535 else 1
    peer = struct.pack('!BBHI', 0, 1, wrong_port ^ 0x2112, 0x7f000001 ^ 0x2112a442)
    attrs = struct.pack('!HH', 0x12, len(peer)) + peer + struct.pack('!HH', 0x13, len(body)) + body
    attrs += bytes(-len(attrs) % 4)
    indication = struct.pack('!HHI12s', 0x17, len(attrs), 0x2112a442, b'Q'*12) + attrs
    before_peer = h.status(client)
    h.front.sendto(indication, h.proxy_client)
    h.status(client, lambda s: int(s['turn_peer']) > int(before_peer['turn_peer']))
    h.no_delivery()
    h.exchange(81)
    # Alter fresh, genuine return packets before delivery. Successful exact
    # payloads prove optional UDP padding was removed before SRTP authentication.
    padded, padding_sizes = [0], set()
    def padding(frame):
        if len(frame) >= 4 and 64 <= frame[0] <= 79:
            length = struct.unpack('!H', frame[2:4])[0]
            if len(frame) == length+4 and len(frame) % 4:
                padded[0] += 1
                pad = -len(frame) % 4
                padding_sizes.add(pad)
                return frame + b'\xa5' * pad
        return frame
    h.back.transform = padding
    h.exchange(91)
    # App sizes 1/2/1178 cover one padding length. Add 3/4 so fresh
    # authenticated packets exercise all three legal UDP padding lengths.
    for size in (3, 4):
        payload = bytes(range(90, 90+size))
        h.server_peer.sendto(payload, (LOOP, h.server_port))
        received = []
        def found():
            try: received.append(h.client_peer.recvfrom(2048))
            except BlockingIOError: pass
            return bool(received)
        h.until(found, 3, 'padded fresh packet was not delivered')
        require(received[0] == (payload, (LOOP, h.client_port)), 'padded packet bytes/source mismatch')
    require(padded[0] >= 3 and padding_sizes == {1, 2, 3}, 'actual fresh packets did not exercise every padding length')
    h.back.transform = None
    # Structural DTLS junk from the exact permitted relay source is rejected
    # before it can mutate the active SSL state.
    before_server = h.status(server)
    h.back.sendto(struct.pack('!HH', channel, 1) + b'\x16', (LOOP, h.control_port))
    h.status(server, lambda s: int(s['malformed_dtls']) > int(before_server['malformed_dtls']))
    require(h.status(server)['state'] == 'running', 'invalid DTLS envelope altered active media')
    h.exchange(101)


def admission(h, client, server):
    before = h.status(server)
    wrong = udp()
    try:
        wrong.sendto(b'\x16', (LOOP, h.media_port))
        h.status(server, lambda s: int(s['media_unknown']) > int(before['media_unknown']) and int(s['cookie_issued']) == 0)
    finally:
        wrong.close()
    channel = int(h.status(client)['channel'])
    # A structurally valid record that is not an initial ClientHello. Send from
    # the actual allocated TURN tuple, without starting a media engine.
    record = bytearray(25)
    record[0:3] = b'\x16\xfe\xff'
    record[11:13] = struct.pack('!H', 12)
    record[13] = 2
    frame = struct.pack('!HH', channel, len(record)) + record
    for _ in range(160):
        h.back.sendto(frame, (LOOP, h.control_port))
    stats = h.status(server, lambda s: int(s['dtls_budget']) >= 1)
    require(int(stats['malformed_dtls']) >= 1 and int(stats['cookie_issued']) == 0, 'pre-admission work was not bounded')
    h.no_delivery()
    until = time.monotonic() + 1.1
    while time.monotonic() < until:
        h.pump(0.02)
    client.send('start')
    ready(h, client, server)
    h.exchange()


def config_cases(h):
    config = h.config('client')
    valid = ''.join(f'{k}={v}\n' for k, v in config.items())
    cases = [valid.replace('network_mode=external', 'network_mode=unknown'),
             valid.replace('turn_host=127.0.0.1', 'turn_host=relay.okcdn.ru'),
             valid.replace('turn_host=127.0.0.1', 'turn_host=0.0.0.0'),
             valid.replace('turn_host=127.0.0.1', 'turn_host=224.0.0.1'),
             valid.replace('turn_host=127.0.0.1', 'turn_host=::1'),
             valid.replace('server_media_address=127.0.0.1', 'server_media_address=255.255.255.255'),
             valid.replace('network_mode=external\n', '').replace('turn_host=127.0.0.1', 'turn_host=203.0.113.42')]
    path = h.path / 'invalid-external.cfg'
    for text in cases:
        path.write_text(text)
        path.chmod(0o600)
        result = subprocess.run([str(h.build / 'wgtw_runtime'), 'client', '--config', str(path)],
                                capture_output=True, text=True, input='', timeout=3)
        require(result.returncode == 2 and result.stderr.startswith('config_error code='), 'invalid profile reached network startup')
        require(h.password not in result.stdout + result.stderr, 'config diagnostic leaked fixture credentials')


def run(h, scenario):
    if scenario == 'config':
        config_cases(h)
        return
    if scenario == 'pending':
        old_run(h, 'shutdown_pending')
        return
    client, server = pair(h, wrong_pin=scenario == 'wrong_pin')
    if scenario == 'admission':
        admission(h, client, server)
    else:
        dropped = [0]
        if scenario == 'keepalive_loss':
            def lose_binding(frame):
                if len(frame)>=20 and frame[:2]==b'\x01\x01':
                    dropped[0]+=1;return None
                return frame
            h.back.transform=lose_binding
        if scenario == 'loss':
            def lose_cookie(frame):
                if len(frame) > 17 and 64 <= frame[0] <= 79 and frame[4] == 22 and frame[17] == 3 and dropped[0] == 0:
                    dropped[0] += 1
                    return None
                return frame
            h.back.transform = lose_cookie
        client.send('start')
        if scenario == 'wrong_pin':
            h.wait_line(client, 'failed category=media_identity ')
            h.no_delivery()
            h.stop_pair(client, server)
            return
        ready(h, client, server)
        if scenario == 'keepalive_loss':
            h.exchange()
            h.wait_line(client,'failed category=turn_receive ',timeout=25)
            require(dropped[0]>0,'keepalive-loss fixture did not drop actual Binding responses')
            h.no_delivery();h.stop_pair(client,server);return
        if scenario == 'keepalive':
            h.exchange()
            h.status(client, lambda s: int(s['binding_keepalives']) >= 1, timeout=15)
            h.exchange()
        if scenario == 'loss':
            require(dropped[0] == 1 and int(h.status(server)['cookie_issued']) >= 2,
                    'cookie-loss case did not discard/recover the actual first challenge')
        if scenario == 'ingress':
            ingress(h, client, server)
        else:
            h.exchange()
    h.stop_pair(client, server)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('--test', required=True)
    args = parser.parse_args()
    h = https = None
    previous = signal.signal(signal.SIGTERM, lambda n, f: (_ for _ in ()).throw(SystemExit(128+n)))
    try:
        h = ExternalHarness(args.build_dir)
        if args.test == 'bootstrap':
            h.start_turn()
            https = Https(h, 'exchange')
            bootstrap_run(h, https, 'exchange', None)
            no_leaks(h)
            require(not https.server.errors, 'bootstrap fixture rejected request shapes')
        else:
            run(h, args.test)
        print('PASS: external ' + args.test)
        return 0
    except Exception as error:
        print('FAIL:', str(error))
        if h:
            print('evidence:', h.path)
            for actor in h.actors:
                for line in actor.lines[-5:]: print(actor.name + ':', line)
        return 1
    finally:
        try:
            if h: h.close()
        finally:
            try:
                if https: https.close()
            finally:
                signal.signal(signal.SIGTERM, previous)


if __name__ == '__main__':
    raise SystemExit(main())
