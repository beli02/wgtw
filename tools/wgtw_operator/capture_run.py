#!/usr/bin/env python3
"""Run the native operator with private, separate per-run diagnostic captures."""
import argparse
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time
import uuid

MAX_FILE = 32 * 1024 * 1024
MAX_STREAM = 64 * 1024 * 1024


def private_read(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('capture input must be an owner-only regular file')
        data = stream.read(MAX_FILE + 1)
        if len(data) > MAX_FILE:
            raise ValueError('capture input exceeds file budget')
        return data, info.st_mtime_ns


def private_write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)



def resource_line(sample):
    resource = sample.get('resources') or {}
    session = resource.get('session') or {}
    cpu, memory = session.get('cpu_cores'), session.get('memory_current_bytes')
    if not (isinstance(cpu, (int, float)) and isinstance(memory, (int, float))):
        return None
    mux = sample.get('server_mux') or {}
    drops = mux.get('drops') or {}
    io = mux.get('socket_io') or {}
    timer = (mux.get('scheduler') or {}).get('timer_delay') or {}
    delay = timer.get('max_us')
    delay_text = f'{delay / 1000:.2f}ms' if isinstance(delay, (int, float)) else '?'
    return (f"[sample {sample.get('elapsed', '?')}s] VPS session CPU {cpu:.2f} cores; "
            f"RAM {memory / 1048576:.1f} MiB; kernel intake drops {io.get('kernel_drops', '?')}; "
            f"pacing expired {drops.get('expired', 0)}; send blocked {io.get('send_blocked', '?')}; "
            f"timer delay max {delay_text}; RX batch limit {io.get('receive_batch_limit', '?')}")

def run(binary, profile, results, lanes, paced_uplink=False):
    profile = profile.resolve(strict=True)
    info = profile.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('operator directory must be owner-only')
    with os.fdopen(os.open(profile / 'client.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'rb') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        previous = {name: private_read(profile / name) for name in ('session.log', 'metrics.json', 'terminal.json')}
    results.mkdir(mode=0o700, parents=True, exist_ok=True)
    started = datetime.now(timezone.utc)
    folder = results / (started.strftime('%Y%m%dT%H%M%SZ') + f'-{lanes}-hooks-' + uuid.uuid4().hex[:6])
    folder.mkdir(mode=0o700)
    for name, value in previous.items():
        if value:
            private_write(folder / ('previous-' + name), value[0])
    print(f'Diagnostics: {folder}\nSampling every 2 seconds; Ctrl+C stops and archives this run.', flush=True)
    command = [str(binary.resolve(strict=True)), '--operator-dir', str(profile),
               '--internet-ipv4', f'--experimental-{lanes}', '--metrics-interval', '2']
    if paced_uplink:
        command.append('--paced-uplink')
    proc = subprocess.Popen(command,
                            start_new_session=True)
    handlers = {}
    for sig in (signal.SIGINT, signal.SIGTERM):
        handlers[sig] = signal.signal(sig, lambda received, _frame: proc.send_signal(received) if proc.poll() is None else None)
    last_key, observed, last_print = -1, 0, 0.0
    old_mtime = previous['metrics.json'][1] if previous['metrics.json'] else None
    last_mtime = old_mtime
    capped = False
    sink_fd = os.open(folder / 'samples.jsonl', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(sink_fd, 'wb') as sink:
            while True:
                try:
                    current_mtime = (profile / 'metrics.json').lstat().st_mtime_ns
                except FileNotFoundError:
                    current_mtime = last_mtime
                if current_mtime != last_mtime:
                    value = private_read(profile / 'metrics.json')
                    if value:
                        samples = json.loads(value[0]).get('samples', [])
                        for sample in samples:
                            key = sample.get('sample_monotonic_us')
                            if not isinstance(key, int) or key <= last_key:
                                continue
                            last_key, observed = key, observed + 1
                            line = json.dumps(sample, separators=(',', ':')).encode() + b'\n'
                            if sink.tell() + len(line) <= MAX_STREAM:
                                sink.write(line)
                            else:
                                capped = True
                        sink.flush()
                        last_mtime = value[1]
                        if samples and time.monotonic() - last_print >= 10:
                            line = resource_line(samples[-1])
                            if line:
                                print(line, flush=True)
                                last_print = time.monotonic()
                if proc.poll() is not None:
                    break
                time.sleep(0.25)
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=45)
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
        for name in ('session.log', 'metrics.json', 'terminal.json'):
            value = private_read(profile / name)
            if value and (previous[name] is None or value[1] != previous[name][1]):
                private_write(folder / name, value[0])
        metadata = {'lanes': lanes, 'started_utc': started.isoformat(),
                    'ended_utc': datetime.now(timezone.utc).isoformat(), 'exit_code': proc.returncode,
                    'sampling_seconds': 2, 'unique_samples_observed': observed, 'stream_capped': capped,
                    'summary_scope': 'Final operator window (up to 128 samples); samples.jsonl retains observed history.',
                    'scope': 'Operator/resource snapshots; not automatic Ookla result capture or exact relay loss.'}
        private_write(folder / 'run.json', (json.dumps(metadata, indent=2) + '\n').encode())
        analyzer = Path(__file__).resolve().parents[2] / 'research/wgtw-lab/metrics_summary.py'
        if analyzer.is_file() and (folder / 'metrics.json').is_file():
            try:
                summary = subprocess.run([sys.executable, str(analyzer), str(folder / 'metrics.json')],
                                         capture_output=True, timeout=10)
                if summary.returncode == 0:
                    private_write(folder / 'summary.json', summary.stdout)
            except (OSError, subprocess.SubprocessError):
                print('Automatic summary unavailable; raw diagnostics are archived.', flush=True)
        print(f'Run archived: {folder}', flush=True)
    return proc.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--operator-dir', type=Path, required=True)
    parser.add_argument('--results-dir', type=Path, required=True)
    parser.add_argument('--lanes', type=int, choices=(30, 40, 60), required=True)
    parser.add_argument('--paced-uplink', action='store_true')
    args = parser.parse_args()
    lock_path = args.operator_dir / 'capture.lock'
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'rb') as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('invalid capture lock')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return run(args.binary, args.operator_dir, args.results_dir, args.lanes, args.paced_uplink)


if __name__ == '__main__':
    raise SystemExit(main())
