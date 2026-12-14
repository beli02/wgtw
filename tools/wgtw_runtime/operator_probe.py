#!/usr/bin/env python3
"""Manual synthetic localhost peer. Never configures VPN, WG, routes or SSH."""
import argparse
import ipaddress
import os
from pathlib import Path
import socket
import time


def port(value):
    n = int(value)
    if not 1 <= n <= 65535:
        raise argparse.ArgumentTypeError('port out of range')
    return n


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='mode', required=True)
    relay = commands.add_parser('set-relay')
    relay.add_argument('--config', default='server.cfg')
    relay.add_argument('--address', required=True)
    relay.add_argument('--port', type=port, required=True)
    for name, local, remote in [('echo', 39112, 39111), ('check', 39102, 39101)]:
        p = commands.add_parser(name)
        p.add_argument('--bind-port', type=port, default=local)
        p.add_argument('--runtime-port', type=port, default=remote)
        p.add_argument('--seconds', type=int, default=120)
    args = parser.parse_args()
    if args.mode == 'set-relay':
        address = ipaddress.IPv4Address(args.address)
        if int(address) >> 24 == 0 or int(address) >> 24 >= 224:
            raise ValueError('relay must be a unicast IPv4 address')
        path = Path(args.config)
        # Do not follow an existing symlink or overwrite an unrelated file.
        source = path.with_suffix('.cfg.template')
        text = source.read_text()
        if text.count('RELAY_ADDRESS') != 1 or text.count('RELAY_PORT') != 1:
            raise ValueError('unexpected config template')
        text = text.replace('RELAY_ADDRESS', str(address)).replace('RELAY_PORT', str(args.port))
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as output:
            output.write(text)
        print('Prepared protected server config. Existing files were not replaced.')
        return
    if not 1 <= args.seconds <= 600 or args.bind_port == args.runtime_port:
        raise ValueError('invalid bounded test parameters')
    peer = ('127.0.0.1', args.runtime_port)
    until = time.monotonic() + args.seconds
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1', args.bind_port))
        sock.settimeout(0.5)
        if args.mode == 'echo':
            count = rejected = 0
            print('Synthetic echo listening on loopback.', flush=True)
            while time.monotonic() < until:
                try:
                    packet, source = sock.recvfrom(2048)
                except socket.timeout:
                    continue
                if source != peer or not 1 <= len(packet) <= 1178:
                    rejected += 1
                    continue
                sock.sendto(packet, peer)
                count += 1
            print(f'Echo finished: packets={count} rejected={rejected}')
        else:
            for size in (1, 2, 3, 4, 1178):
                packet = bytes((i * 17 + size) & 255 for i in range(size))
                sock.sendto(packet, peer)
                while True:
                    if time.monotonic() >= until:
                        raise TimeoutError('synthetic reply deadline')
                    try:
                        reply, source = sock.recvfrom(2048)
                    except socket.timeout:
                        continue
                    if source != peer or reply != packet:
                        raise ValueError('synthetic reply mismatch')
                    break
            print('PASS: exact synthetic echo for 1/2/3/4/1178 bytes; no VPN/WG configuration was used.')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('Test stopped: input, file, socket, build, or reply check failed. No network configuration was changed.')
        raise SystemExit(1)
