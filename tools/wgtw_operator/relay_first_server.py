#!/usr/bin/env python3
"""Persistent unprivileged relay listeners; no SSH, provisioning, routes or firewall edits.

The administrator separately provisions WG, NAT and narrowly scoped service access.
This companion owns only its mux and per-lane runtime processes.
"""
import argparse
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import tempfile
import time


def profile(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags)
    with os.fdopen(fd) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 16384:
            raise ValueError('protected server configuration required')
        result = {}
        for line in stream:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            key, value = line.split('=', 1)
            if key in result:
                raise ValueError('duplicate configuration key')
            result[key] = value
        return result


def lane_port(i):
    return i + (39213 if i < 2 else 39400)


def decode_worker_line(line, fixed_lane):
    """Decode one shared-runtime stdout record.

    Contract: "lane_<EVENT> index=<INDEX>[ <detail>]" — the per-process runtime
    record with the event word lifted into the tag. Returns the lane, the
    event word and the reconstructed per-process record. Per-lane workers emit
    their records untagged; fixed_lane attributes the record's first word and
    full body to the owning lane.
    """
    if fixed_lane is not None:
        return fixed_lane, line.split(maxsplit=1)[0] if line else line, line
    fields = line.split(maxsplit=2)
    if len(fields) < 2 or not fields[0].startswith(b'lane_') or not fields[1].startswith(b'index='):
        return None, line, line
    try:
        lane = int(fields[1][len(b'index='):])
    except ValueError as error:
        raise RuntimeError('invalid shared runtime lane index') from error
    event = fields[0][len(b'lane_'):]
    detail = event if len(fields) < 3 else event + b' ' + fields[2]
    return lane, event, detail


def serve(args):
    original = profile(args.config)
    children = []
    selector = selectors.DefaultSelector()
    stopped = False
    def stop(*_):
        nonlocal stopped
        stopped = True
    previous = {sig: signal.signal(sig, stop) for sig in (signal.SIGINT, signal.SIGTERM)}
    def launch(command, lane=None):
        p = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        os.set_blocking(p.stdout.fileno(), False)
        selector.register(p.stdout, selectors.EVENT_READ, [lane, bytearray()])
        children.append(p)
        return p
    with tempfile.TemporaryDirectory(prefix='wgtw-relay-first-') as directory:
        try:
            mux = launch([str(args.mux), '--listen', '39211', '--peer', '39212',
                '--pace-kib', '247', '--burst-bytes', '16384', '--overhead-bytes', '30',
                '--queue-packets', '512', '--queue-bytes', '524288', '--queue-ms', '40',
                *[v for i in range(args.lanes) for v in ('--lane', str(lane_port(i)))]])
            def activate(i, up):
                mux.stdin.write(f'{"up" if up else "down"} {lane_port(i)}\n'.encode())
                mux.stdin.flush()
            active = set()
            config_paths = []
            for i in range(args.lanes):
                config = {k: v for k, v in original.items() if not k.startswith('expected_relay_')}
                config.update(relay_first='on', local_bind_port=str(lane_port(i)),
                              wg_peer_port='39211', server_media_bind_port=str(56671+i))
                path = Path(directory) / f'lane-{i}.cfg'
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, 'w') as out:
                    out.write(''.join(f'{k}={v}\n' for k, v in config.items()))
                config_paths.append(path)
                if not args.shared_engine:
                    launch([str(args.runtime), 'server', '--config', str(path)], i)
            if args.shared_engine:
                launch([str(args.runtime), 'server',
                        *[v for path in config_paths for v in ('--config', str(path))]])
            print('relay_first_listeners_started', flush=True)
            while not stopped:
                if any(p.poll() is not None for p in children):
                    raise RuntimeError('owned worker exited')
                for key, _ in selector.select(.2):
                    lane, pending = key.data
                    data = os.read(key.fd, 4096)
                    if not data:
                        selector.unregister(key.fileobj)
                        continue
                    pending.extend(data)
                    if len(pending) > 16384:
                        raise RuntimeError('bounded worker output exceeded')
                    while b'\n' in pending:
                        line, _, rest = pending.partition(b'\n');pending[:] = rest
                        worker_lane, event, _detail = decode_worker_line(line, lane)
                        if worker_lane is None:
                            continue
                        if event == b'media_ready':
                            active.add(worker_lane);activate(worker_lane, True)
                            print(f'lane_admitted index={worker_lane} active={len(active)}', flush=True)
                        elif event == b'listening':
                            active.discard(worker_lane);activate(worker_lane, False)
                            print(f'listener_ready index={worker_lane}', flush=True)
                        elif event == b'failed':
                            raise RuntimeError('runtime failure')
        finally:
            for p in children:
                if p.poll() is None:
                    try:p.stdin.write(b'stop\n');p.stdin.flush()
                    except (BrokenPipeError, OSError):pass
            deadline = time.monotonic()+25
            for p in children:
                try:p.wait(timeout=max(.01, deadline-time.monotonic()))
                except subprocess.TimeoutExpired:p.kill();p.wait()
                p.stdin.close();p.stdout.close()
            selector.close()
            for sig, handler in previous.items():signal.signal(sig, handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--mux', type=Path, required=True)
    parser.add_argument('--lanes', type=int, choices=range(1,61), default=40)
    parser.add_argument('--shared-engine', action='store_true',
                        help='run all lane sessions in one unprivileged runtime process')
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error('run under the dedicated unprivileged transport account')
    args.runtime = args.runtime.resolve(strict=True);args.mux=args.mux.resolve(strict=True)
    serve(args)

if __name__ == '__main__':
    try:main()
    except (ValueError, OSError, RuntimeError):
        raise SystemExit('relay_first_server_failed')
