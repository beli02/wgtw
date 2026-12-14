#!/usr/bin/env python3
"""Root-owned, single-profile VPS management. Never prints WireGuard secrets."""
import argparse
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import time
import uuid

from common import MAX_LANES, atomic_json, endpoint, network, protected, public_key, read_json, session_id

BASE = Path('/opt/wgtw')
RUN = Path('/run/wgtw')
IFACE = 'wgtw'
WG_UNIT = 'wgtw-wireguard.service'
SESSION_UNIT = 'wgtw-session.service'


def command(args, data=None, timeout=20):
    result = subprocess.run(args, input=data, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        failure = RUN/'platform-error.json'
        if RUN.is_dir() and not failure.exists():
            atomic_json(failure, dict(operation=args[:2], code=result.returncode,
                                     detail=result.stderr[-2000:] if args[0] != 'wg' else 'WireGuard stderr redacted'))
        raise RuntimeError('platform_command_failed')
    return result.stdout


def profile():
    value = read_json(BASE/'control/profile.json', uid=0)
    value['network'] = network(value['network'])
    public_key(value['client_public_key'])
    public_key(value['server_public_key'])
    return value


def input_chain():
    rules = json.loads(command(['nft', '-j', 'list', 'ruleset']))
    chains = [c for entry in rules.get('nftables', [])
              if (c := entry.get('chain', {})).get('hook') == 'input' and c.get('family') in ('ip', 'inet') and c.get('table') != 'wgtw']
    if len(chains) != 1:
        raise ValueError('input_chain_topology_requires_review')
    return [chains[0]['family'], chains[0]['table'], chains[0]['name']]


def delete_tag(tag):
    rules = json.loads(command(['nft', '-j', '-a', 'list', 'ruleset']))
    matches = [r for entry in rules.get('nftables', []) if (r := entry.get('rule', {})).get('comment') == tag]
    if len(matches) > 1:
        raise ValueError('ambiguous_owned_rule')
    for rule in matches:
        command(['nft', 'delete', 'rule', rule['family'], rule['table'], rule['chain'], 'handle', str(int(rule['handle']))])


def wg_status():
    latest = command(['wg', 'show', IFACE, 'latest-handshakes']).splitlines()
    transfers = command(['wg', 'show', IFACE, 'transfer']).splitlines()
    return dict(handshake=max([int(line.split()[1]) for line in latest] or [0]),
                received=sum(int(line.split()[1]) for line in transfers),
                sent=sum(int(line.split()[2]) for line in transfers))


def ensure_runtime():
    RUN.mkdir(mode=0o711, exist_ok=True)
    if RUN.stat().st_uid != 0 or RUN.stat().st_mode & 0o022:
        raise ValueError('root_runtime_directory_required')
    account=pwd.getpwnam('wgtw')
    app=RUN/'app';fresh=not app.exists()
    app.mkdir(mode=0o700,exist_ok=True)
    info=app.lstat()
    if not stat.S_ISDIR(info.st_mode) or (not fresh and info.st_uid!=account.pw_uid):
        raise ValueError('owned_app_directory_required')
    if fresh:os.chown(app,account.pw_uid,account.pw_gid)
    app.chmod(0o700)


def wg_up():
    p = profile();n = p['network'];state = RUN/'wg-state.json'
    existing = subprocess.run(['ip', 'link', 'show', 'dev', IFACE], capture_output=True).returncode == 0
    if existing:
        owned = read_json(state, uid=0)
        if not owned.get('owned') or command(['wg', 'show', IFACE, 'public-key']).strip() != p['server_public_key']:
            raise ValueError('interface_ownership_mismatch')
        return
    # Refuse to replace any existing explicit peer route.
    for route in json.loads(command(['ip', '-j', '-4', 'route', 'show', 'table', 'all'])):
        if route.get('dst') == n['client_ip']+'/32' or route.get('dst') == n['client_ip']:
            raise ValueError('peer_route_already_exists')
    if subprocess.run(['nft', 'list', 'table', 'inet', 'wgtw'], capture_output=True).returncode == 0:
        raise ValueError('guard_table_already_exists')
    created = False;guard = False
    try:
        # A dedicated early DROP applies to IPv4 AND IPv6. ACCEPTs remain in the
        # existing input chain; no existing table/policy is flushed or replaced.
        guard_text='table inet wgtw {\n chain guard {\n type filter hook input priority -310; policy accept;\n udp dport 39212 iifname != "lo" drop\n }\n}\n'
        command(['nft', '--check', '-f', '-'], data=guard_text)
        command(['nft', '-f', '-'], data=guard_text)
        guard = True
        anchor = input_chain()
        command(['nft', 'insert', 'rule', *anchor, 'iifname', IFACE, 'ip', 'saddr', n['client_ip'], 'ip', 'daddr', n['server_ip'], 'ip', 'protocol', 'icmp', 'accept', 'comment', '"wgtw-base-icmp"'])
        command(['nft', 'insert', 'rule', *anchor, 'iifname', IFACE, 'ip', 'saddr', n['client_ip'], 'ip', 'daddr', n['server_ip'], 'tcp', 'dport', '7081', 'accept', 'comment', '"wgtw-base-http"'])
        command(['ip', 'link', 'add', 'dev', IFACE, 'type', 'wireguard']);created = True
        command(['wg', 'setconf', IFACE, str(BASE/'keys/server.conf')])
        command(['ip', 'address', 'add', n['server_ip']+'/32', 'dev', IFACE])
        command(['ip', 'link', 'set', 'dev', IFACE, 'mtu', '1120', 'up'])
        command(['ip', 'route', 'add', n['client_ip']+'/32', 'dev', IFACE])
        atomic_json(state, dict(owned=True))
    except BaseException:
        if created:
            subprocess.run(['ip', 'link', 'delete', 'dev', IFACE], capture_output=True)
        for tag in ['wgtw-base-icmp', 'wgtw-base-http']:
            delete_tag(tag)
        if guard:
            command(['nft', 'delete', 'table', 'inet', 'wgtw'])
        raise


def wg_down():
    p = profile()
    if (RUN/'wg-state.json').exists():
        owned = read_json(RUN/'wg-state.json', uid=0)
        if not owned.get('owned'):
            raise ValueError('interface_ownership_mismatch')
        if subprocess.run(['ip', 'link', 'show', 'dev', IFACE], capture_output=True).returncode == 0:
            if command(['wg', 'show', IFACE, 'public-key']).strip() != p['server_public_key']:
                raise ValueError('interface_ownership_mismatch')
            command(['ip', 'link', 'delete', 'dev', IFACE])
        for tag in ['wgtw-base-icmp', 'wgtw-base-http']:
            delete_tag(tag)
        command(['nft', 'delete', 'table', 'inet', 'wgtw'])
        (RUN/'wg-state.json').unlink()


def checked_session(value):
    sid = session_id(value)
    current = read_json(RUN/'session.json', uid=0)
    if current.get('id') != sid:
        raise ValueError('stale_session')
    return current


def session_endpoints(address, port, address2=None, port2=None, pool=None):
    first = endpoint(address, port)
    if pool is not None:
        if address2 is not None or port2 is not None or not isinstance(pool, list) or not 2 <= len(pool) < MAX_LANES:
            raise ValueError('invalid_pool')
        endpoints = [first]
        for pair in pool:
            if not isinstance(pair, list) or len(pair) != 2 or type(pair[1]) is not int:
                raise ValueError('invalid_pool_endpoint')
            endpoints.append(endpoint(*pair))
        if len(set(endpoints)) != len(endpoints):
            raise ValueError('duplicate_relay_endpoint')
        return endpoints
    if address2 is None and port2 is None:
        return [first]
    if address2 is None or port2 is None:
        raise ValueError('incomplete_second_relay_endpoint')
    second = endpoint(address2, port2)
    if first == second:
        raise ValueError('duplicate_relay_endpoint')
    return [first, second]


def parse_pool(value):
    if value is None:
        return None
    if len(value) > 2048:
        raise ValueError('pool_input_too_large')
    pool = json.loads(value)
    if not isinstance(pool, list):
        raise ValueError('invalid_pool')
    return pool


def pool_capacity():
    limits = dict(line.split('=', 1) for line in command([
        'systemctl', 'show', SESSION_UNIT, '-p', 'TasksMax', '-p', 'MemoryMax'
    ]).splitlines())
    tasks = limits['TasksMax']
    memory = limits['MemoryMax']
    task_cap = MAX_LANES if tasks == 'infinity' else int(tasks) - 8
    memory_cap = MAX_LANES if memory == 'infinity' else (int(memory) // 1024**2 - 64) // 8
    return max(0, min(MAX_LANES, task_cap, memory_cap))


def dispatch(args):
    ensure_runtime()
    lock = os.open(RUN/'control.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.action == 'wg-up':
            wg_up();return dict(wireguard_ready=True)
        if args.action == 'wg-down':
            wg_down();return dict(wireguard_stopped=True)
        if args.action == 'ready':
            active = all(subprocess.run(['systemctl','is-active','--quiet',name]).returncode == 0
                         for name in [WG_UNIT,'wgtw-probe.service'])
            result = dict(ready=active, session_active=subprocess.run(['systemctl','is-active','--quiet',SESSION_UNIT]).returncode == 0)
            if getattr(args, 'capacity', False):
                result['pool_capacity'] = pool_capacity()
                result['native_mux_ready'] = os.access(BASE/'bin/wgtw_parallel_mux', os.X_OK)
            return result
        if args.action == 'start':
            endpoints = session_endpoints(args.address, args.port, getattr(args, 'address2', None),
                                          getattr(args, 'port2', None),
                                          parse_pool(getattr(args, 'pool', None)))
            address, port = endpoints[0]
            if command(['systemctl', 'is-active', WG_UNIT]).strip() != 'active':
                raise ValueError('wireguard_service_not_ready')
            active_state = command(['systemctl', 'show', SESSION_UNIT, '-p', 'ActiveState', '--value']).strip()
            if active_state not in ('inactive', 'failed'):
                raise ValueError('session_already_active')
            if len(endpoints) > 1 and not os.access(BASE/'bin/wgtw_parallel_mux', os.X_OK):
                raise ValueError('native_mux_not_staged')
            if len(endpoints) > 2:
                if len(endpoints) > pool_capacity():
                    raise ValueError('pool_exceeds_session_resource_budget')
            sid = uuid.uuid4().hex
            selected = dict(id=sid, address=address, port=port, internet=getattr(args,'internet',0)==1)
            if len(endpoints) == 2:
                selected['address2'], selected['port2'] = endpoints[1]
            if len(endpoints) > 2:
                selected['pool'] = endpoints[1:]
            atomic_json(RUN/'session.json', selected)
            atomic_json(RUN/'lease.json', dict(id=sid, sequence=0))
            atomic_json(RUN/'status.json', dict(id=sid, state='starting'))
            if subprocess.run(['systemctl','is-failed','--quiet',SESSION_UNIT]).returncode == 0:
                command(['systemctl', 'reset-failed', SESSION_UNIT])
            command(['systemctl', 'start', SESSION_UNIT])
            return dict(id=sid, state='starting')
        current = checked_session(args.id)
        if args.action == 'heartbeat':
            old = read_json(RUN/'lease.json', uid=0)
            if old.get('id') != current['id']:
                raise ValueError('stale_lease')
            disabled = getattr(args, 'disabled', None)
            if disabled is None:
                disabled = 0
            count = 1 + len(current.get('pool', ()))
            weights = getattr(args, 'weights', None)
            if weights is not None and (count < 3 or len(weights) != count or any(w not in '1234' for w in weights)):
                raise ValueError('invalid_lane_weights')
            if not 0 <= disabled < (1 << count) or (disabled and count < 3):
                raise ValueError('invalid_disabled_lanes')
            atomic_json(RUN/'lease.json', dict(id=current['id'], sequence=int(old['sequence'])+1,
                                              disabled=old.get('disabled', 0) | disabled, weights=weights))
            return dict(lease_renewed=True)
        if args.action == 'stop':
            command(['systemctl', 'stop', SESSION_UNIT], timeout=15)
        result = read_json(RUN/'status.json', cap=65536, uid=0)
        result['wireguard'] = wg_status()
        return result
    finally:
        os.close(lock)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['wg-up', 'wg-down', 'ready', 'start', 'heartbeat', 'status', 'stop'])
    parser.add_argument('--address');parser.add_argument('--port', type=int);parser.add_argument('--id')
    parser.add_argument('--address2')
    parser.add_argument('--port2', type=int)
    parser.add_argument('--pool')
    parser.add_argument('--disabled', type=int)
    parser.add_argument('--weights')
    parser.add_argument('--capacity', type=int, choices=[1])
    parser.add_argument('--internet',type=int,choices=[0,1],default=0)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise ValueError('root_controller_required')
    print(json.dumps(dispatch(args), separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print(json.dumps(dict(error=type(error).__name__, reason=str(error) if isinstance(error, ValueError) else 'platform_operation_failed')))
        raise SystemExit(1)
