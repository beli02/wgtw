#!/usr/bin/env python3
"""Supervise one leased VPS session and its unprivileged transport children."""
import json
import os
import pwd
import selectors
import signal
import subprocess
import sys
import time

from common import lane_local_port, atomic_json, read_json, session_id
from vps_control import BASE, RUN, command, delete_tag, input_chain, profile, session_endpoints
from internet_exit import exit_rules


def remove_exit():
    if subprocess.run(['nft', 'list', 'table', 'ip', 'wgtw_exit'], capture_output=True).returncode == 0:
        command(['nft', 'delete', 'table', 'ip', 'wgtw_exit'])


def media_tags(sid, count):
    return [f'wgtw-media-{sid}'] + [f'wgtw-media-{sid}-{i}' for i in range(2, count + 1)]


def cleanup_exit():
    # ExecStopPost covers abrupt supervisor death. The control lease prevents
    # the next session from starting while systemd is still deactivating this one.
    errors = []
    try:
        selected = read_json(RUN/'session.json', uid=0)
    except FileNotFoundError:
        selected = None
    except Exception as error:
        selected = None
        errors.append(error)
    if selected is not None:
        try:
            count = 1 + len(selected.get('pool', ())) + int('address2' in selected)
            tags = media_tags(session_id(selected['id']), count)
        except Exception as error:
            tags = []
            errors.append(error)
        for tag in tags:
            try:
                delete_tag(tag)
            except Exception as error:
                errors.append(error)
    try:
        remove_exit()
    except Exception as error:
        errors.append(error)
    if errors:
        raise RuntimeError('session_cleanup_failed') from errors[0]


def send(proc, line):
    proc.stdin.write((line + '\n').encode())
    proc.stdin.flush()


def stop_children(children):
    # Ask all children to stop before waiting on any one of them.
    for child in children:
        proc = child['proc']
        if proc.poll() is None:
            try:
                send(proc, 'stop')
            except OSError:
                pass
        try:
            proc.stdin.close()
        except OSError:
            pass

    deadline = time.monotonic() + 5
    for child in children:
        proc = child['proc']
        try:
            proc.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            proc.kill()
    deadline = time.monotonic() + 1
    for child in children:
        proc = child['proc']
        try:
            proc.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            continue
        if child['lane'] is not None:
            tail = child['buffer'] + (proc.stdout.read(16384) or b'')
            child['drained'] |= b'closed drained=1' in tail
        proc.stdout.close()
    return bool(children) and all(
        (child['proc'].returncode == 0 or (child.get('disabled') and child['proc'].returncode == 3))
        and (child['lane'] is None or child['drained'])
        for child in children
    )


def run():
    os.umask(0o077)
    selected = read_json(RUN/'session.json', uid=0)
    sid = session_id(selected['id'])
    endpoints = session_endpoints(selected['address'], selected['port'],
                                 selected.get('address2'), selected.get('port2'), selected.get('pool'))
    parallel = len(endpoints) > 1
    account = pwd.getpwnam('wgtw')
    p = profile()
    network = p['network']
    lanes = [dict(state='starting') for _ in endpoints]
    state = dict(id=sid, state='starting', reason='none')
    if parallel:
        state['lanes'] = lanes
    children = []
    configs = []
    tags = []
    selector = selectors.DefaultSelector()
    stopped = False
    lease_sequence = -1
    last_lease = time.monotonic()
    last_status = 0
    exit_installed = False
    mux = None
    mux_ready = not parallel
    mux_enabled = False
    last_snapshot = ''
    applied_weights = None

    def stop(signum, frame):
        nonlocal stopped
        stopped = True

    def spawn(args, lane=None):
        proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, user=account.pw_uid,
                                group=account.pw_gid, extra_groups=[], umask=0o077)
        child = dict(proc=proc, lane=lane, buffer=b'', drained=False)
        children.append(child)
        os.set_blocking(proc.stdout.fileno(), False)
        selector.register(proc.stdout, selectors.EVENT_READ, child)
        return proc

    def disable_lane(child):
        lane = child['lane']
        if child.get('disabled'):
            return
        send(mux, f'down {native_ports[lane]}')
        delete_tag(media_tags(sid, len(lanes))[lane])
        child['disabled'] = True
        child['stop_deadline'] = time.monotonic() + 6
        lanes[lane]['state'] = 'failed'
        if child['proc'].poll() is None:
            try:
                send(child['proc'], 'stop')
            except OSError:
                child['proc'].terminate()

    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, stop)
    try:
        if selected.get('internet') is True:
            rules = exit_rules(network['client_ip'])
            command(['nft', '--check', '-f', '-'], data=rules)
            command(['nft', '-f', '-'], data=rules)
            exit_installed = True
        anchor = input_chain()
        native_ports = [lane_local_port(i, server=True) for i in range(len(endpoints))] if parallel else [network['server_bind_port']]
        peer_port = network['server_bind_port'] if parallel else network['server_wg_port']

        if parallel:
            mux = spawn([str(BASE/'bin/wgtw_parallel_mux'),
                         '--listen', str(network['server_bind_port']),
                         '--peer', str(network['server_wg_port']),
                         *(arg for port in native_ports for arg in ('--lane', str(port)))])

        for lane, (address, port) in enumerate(endpoints):
            tag = media_tags(sid, len(lanes))[lane]
            tags.append(tag)
            media_port = network['server_media_port'] + lane
            command(['nft', 'insert', 'rule', *anchor, 'ip', 'saddr', address, 'udp',
                     'sport', str(port), 'udp', 'dport', str(media_port), 'counter',
                     'accept', 'comment', '"' + tag + '"'])
            config = RUN/'app'/(sid + (f'-{lane + 1}' if parallel else '') + '.cfg')
            values = dict(network_mode='external', cert_pem_path=str(BASE/'server/server-cert.pem'),
                          key_pem_path=str(BASE/'server/server-key.pem'),
                          peer_fingerprint=p['client_transport_pin'], local_bind_port=native_ports[lane],
                          wg_peer_port=peer_port, server_media_bind_address='0.0.0.0',
                          server_media_bind_port=media_port, expected_relay_address=address,
                          expected_relay_port=port)
            fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            configs.append(config)
            with os.fdopen(fd, 'w') as stream:
                stream.write(''.join(f'{key}={value}\n' for key, value in values.items()))
                os.fchown(stream.fileno(), account.pw_uid, account.pw_gid)
            spawn([str(BASE/'bin/wgtw_runtime'), 'server', '--config', str(config)], lane)

        while not stopped:
            now = time.monotonic()
            lease = read_json(RUN/'lease.json', uid=0)
            if lease.get('id') != sid:
                state['reason'] = 'lease_replaced'
                break
            sequence = lease.get('sequence')
            if not isinstance(sequence, int) or sequence < 0:
                raise ValueError('invalid_lease_sequence')
            if sequence > lease_sequence:
                lease_sequence, last_lease = sequence, now
            if now - last_lease > 45:
                state['reason'] = 'lease_expired'
                break
            if mux_enabled and len(lanes) > 2:
                weights = lease.get('weights')
                if weights and weights != applied_weights:
                    for port, weight in zip(native_ports, weights):
                        send(mux, f'weight {port} {weight}')
                    applied_weights = weights
                for child in children:
                    lane = child['lane']
                    if lane is None:
                        continue
                    if lease.get('disabled', 0) & (1 << lane):
                        disable_lane(child)
                    if child.get('disabled') and now >= child['stop_deadline'] and child['proc'].poll() is None:
                        child['proc'].kill()
            if now - last_status >= 10:
                for child in children:
                    if not child.get('disabled') and child['proc'].poll() is None:
                        try:
                            send(child['proc'], 'status')
                        except BrokenPipeError:
                            pass
                last_status = now
            for key, _ in selector.select(0.2):
                child = key.data
                data = os.read(key.fd, 4096)
                if not data:
                    selector.unregister(key.fileobj)
                    continue
                child['buffer'] += data
                if len(child['buffer']) > 16384:
                    raise ValueError('bounded_status_output')
                while b'\n' in child['buffer']:
                    line, _, child['buffer'] = child['buffer'].partition(b'\n')
                    text = line.decode('utf-8', errors='replace')
                    lane = child['lane']
                    if lane is None:
                        if text == 'ready':
                            mux_ready = True
                        elif text.startswith('{'):
                            state['mux'] = json.loads(text)
                    elif text == 'listening' and not child.get('disabled'):
                        lanes[lane]['state'] = 'listening'
                    elif text == 'media_ready':
                        if not child.get('disabled'):
                            lanes[lane]['state'] = 'running'
                    elif text.startswith('status '):
                        lanes[lane]['transport'] = text
                        if lane == 0:
                            state['transport'] = text
                    elif text.startswith('failed '):
                        if mux_enabled and len(lanes) > 2:
                            disable_lane(child)
                        else:
                            lanes[lane]['state'] = 'failed'
                            state['state'], state['reason'] = 'failed', text
                    elif text.startswith('closed drained=1'):
                        child['drained'] = True
            exited = [child for child in children if child['proc'].poll() is not None and not child.get('disabled')]
            if mux_enabled and len(lanes) > 2:
                for child in exited:
                    if child['lane'] is not None:
                        disable_lane(child)
                exited = [child for child in exited if child['lane'] is None]
                if all(lane['state'] == 'failed' for lane in lanes):
                    state['state'], state['reason'] = 'failed', 'all_lanes_failed'
            if state['state'] == 'failed' or exited:
                if state['state'] != 'failed':
                    state['reason'] = 'runtime_exited'
                break
            if mux_ready and all(lane['state'] == 'running' for lane in lanes):
                if parallel and not mux_enabled:
                    for port in native_ports:
                        send(mux, f'up {port}')
                    mux_enabled = True
                state['state'] = 'running'
            elif mux_ready and all(lane['state'] in ('listening', 'running') for lane in lanes):
                state['state'] = 'listening'
            snapshot = json.dumps(state)
            if snapshot != last_snapshot:
                atomic_json(RUN/'status.json', state)
                last_snapshot = snapshot
    except Exception as error:
        state['reason'], state['state'] = type(error).__name__, 'failed'
    finally:
        try:
            drained = stop_children(children)
        finally:
            selector.close()
            rule_removed = True
            for tag in tags:
                try:
                    delete_tag(tag)
                except Exception:
                    rule_removed = False
            if exit_installed:
                try:
                    remove_exit()
                except Exception:
                    rule_removed = False
            for config in configs:
                config.unlink(missing_ok=True)
        state.update(state='stopped', drained=drained, rule_removed=rule_removed)
        atomic_json(RUN/'status.json', state)
        print(f'session_closed drained={int(drained)} rule_removed={int(rule_removed)}', flush=True)


if __name__ == '__main__':
    if sys.argv[1:] == ['--cleanup-exit']:
        cleanup_exit()
    else:
        run()
