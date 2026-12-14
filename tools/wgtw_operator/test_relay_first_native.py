#!/usr/bin/env python3
"""Native relay-first supervisor regression with real binaries over owned loopback.

Exercises the built wgtw_relay_first_server supervisor — which launches only
native binaries (wgtw_shared_runtime, wgtw_parallel_mux) — against a disposable
coturn fixture and the existing exact bidirectional payload fixture. Verified:
listener readiness, authenticated media activating exactly the mapped mux lane,
exact 1/2/1178-byte payloads both directions, re-listen after client closure,
SIGTERM and SIGINT shutdown that reaps children, releases ports and removes the
owned temporary configuration, child-failure reporting with full child drain,
partial-startup cleanup, a partial config-write failure with owned cleanup,
protected-profile rejection before any launch, two-lane port mapping with
per-lane admission isolation, two simultaneous lanes of one real shared client
with the operator's stop_lane/repair sequence on lane 0, 40 simultaneous
route-gated shared-client lanes on the operator's full port mapping, and the
opt-in integrated server mode at one and 40 lanes — one shared-server child
with an embedded mux plane, no separate server mux process and no per-lane
server hop sockets — with per-lane app_in/delivered payload deltas,
stop/repair of one lane while peers keep carrying exact payloads, and live
process identities re-checked from the process table, and the opt-in
integrated client mode at one (unpaced and paced) and 40 lanes — the shared
client child embeds the client mux plane on the stable WG endpoints 39201/
39202, former client lane ports stay unbound identities, the mux_status
record is routed through the shared process, and both sides run integrated
with no mux process at all.
No SSH, VPS, VK, OS routes or candidate launcher.
"""
import argparse
import json
import resource
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'wgtw_runtime'))
from run_local_test import Actor, Harness, LOOP, require  # noqa: E402

SUPERVISOR = 'wgtw_relay_first_server'
# lane_port(i) = i + (39213 if i < 2 else 39400): lane 1 holds 39214; 39400 is
# unmapped for a two-lane supervisor and must stay free.
MUX_LISTEN, MUX_PEER, LANE0_PORT, LANE1_PORT, MEDIA0_PORT, MEDIA1_PORT = \
    39211, 39212, 39213, 39214, 56671, 56672
# Client-side operator wiring (mac_operator local_port/prepare_lanes): the
# client mux listens on the fixed WireGuard endpoint 39201, forwards to peer
# 39202, and client lanes bind 39203+i toward it.
CLIENT_MUX_LISTEN, CLIENT_MUX_PEER, CLIENT_LANE0_PORT, CLIENT_LANE1_PORT = \
    39201, 39202, 39203, 39204


def server_lane_port(i):
    """The supervisor's mapping, not an extrapolation of the first two."""
    return i + (39213 if i < 2 else 39400)


def client_lane_port(i):
    """mac_operator local_port(i): 39203+i for the first two, 39300+i beyond."""
    return i + (39203 if i < 2 else 39300)


def media_lane_port(i):
    return 56671 + i


def exchange(h, server_wire):
    """Exact payloads both directions through the real mux and shared lane."""
    for size in (1, 2, 1178):
        for source, destination, target, expected, seed in (
                (h.client_peer, h.client_port, server_wire, MUX_LISTEN, 51),
                (server_wire, MUX_LISTEN, h.client_peer, h.client_port, 58)):
            payload = bytes((i * 17 + seed) & 255 for i in range(size))
            source.sendto(payload, (LOOP, destination))
            found = []

            def receive():
                try:
                    found.append(target.recvfrom(2048))
                except (BlockingIOError, ConnectionRefusedError):
                    pass
                return bool(found)

            h.until(receive, 3, f'{size}-byte payload delivery deadline')
            require(found[0] == (payload, (LOOP, expected)),
                    'payload bytes or stable source endpoint mismatch')


def port_released(port, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.bind((LOOP, port))
            return True
        except OSError:
            time.sleep(0.1)
        finally:
            probe.close()
    return False


def port_occupied(port):
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.bind((LOOP, port))
        return False
    except OSError:
        return True
    finally:
        probe.close()


def state_empty(state_dir):
    return list(state_dir.iterdir()) == []


def fsize_limited():
    """Child-only reproducer ceiling: an 8-byte file-size limit with SIGXFSZ
    ignored makes the supervisor's own lane-config write fail after creation,
    the exact partial-write shape, without touching the test harness itself."""
    resource.setrlimit(resource.RLIMIT_FSIZE, (8, 8))
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)


def base_config(h):
    return {'cert_pem_path': str(h.path / 'server_cert.pem'),
            'key_pem_path': str(h.path / 'server_key.pem'),
            'peer_fingerprint': h.fp['client'],
            'server_media_bind_address': LOOP}


def supervisor_command(h, lanes=1, state_dir=None):
    state_dir = state_dir or h.path / 'native-state'
    return [str(h.build / SUPERVISOR), '--config', str(h.path / 'server-base.cfg'),
            '--runtime', str(h.build / 'wgtw_shared_runtime'),
            '--mux', str(h.build / 'wgtw_parallel_mux'),
            '--lanes', str(lanes), '--state-dir', str(state_dir)]


def wait_new_line(h, actor, prefix, after, timeout):
    """Require a record emitted strictly after line index `after`.

    Re-listen assertions must observe a genuinely new event rather than the
    initial startup record.
    """
    h.until(lambda: any(line.startswith(prefix) for line in actor.lines[after:]), timeout,
            actor.name + ' did not report a new ' + prefix)
    return next(line for line in actor.lines[after:] if line.startswith(prefix))


def stop_supervisor(h, supervisor, ports, state_dir):
    supervisor.proc.terminate()
    h.until(lambda: supervisor.proc.poll() is not None, 30, 'supervisor shutdown deadline')
    require(supervisor.proc.returncode == 0, 'supervisor did not stop cleanly')
    for port in ports:
        require(port_released(port), f'supervisor left port {port} bound')
    require(state_empty(state_dir), 'supervisor left owned temporary configuration')


def healthy_lane(h):
    control = h.start_turn()
    h.write_config('server-base', base_config(h))
    state_dir = h.path / 'native-state-healthy'
    state_dir.mkdir()
    supervisor = Actor(h, 'native-supervisor', supervisor_command(h, 1, state_dir))
    # Real shared-server records must reach the native supervisor: the listener
    # readiness line only appears after decoding lane_listening index=0.
    h.wait_line(supervisor, 'listener_ready index=0', 15)
    cc = h.config('client', control)
    cc.update(server_media_port=MEDIA0_PORT, relay_first='on')
    client = h.launch('client', h.write_config('client', cc))
    h.wait_line(client, 'media_ready', 20)
    # media_ready must activate exactly lane 0's mapped mux port.
    h.wait_line(supervisor, 'lane_admitted index=0 active=1', 10)
    # The supervisor's mux forwards lane traffic to its WireGuard peer port;
    # the fixture owns that endpoint, acting as the server-side WireGuard.
    server_wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        server_wire.bind((LOOP, MUX_PEER))
        server_wire.setblocking(False)
        exchange(h, server_wire)
    finally:
        server_wire.close()
    relisten_mark = len(supervisor.lines)
    client.send('stop')
    h.finish(client)
    # A closed client returns the lane to a NEW decoded listening record and
    # the supervisor deactivates the mux lane again.
    wait_new_line(h, supervisor, 'listener_ready index=0', relisten_mark, 30)
    stop_supervisor(h, supervisor, (MUX_LISTEN, LANE0_PORT, MEDIA0_PORT), state_dir)
    print('ok: native supervisor readiness, authenticated media, lane activation, '
          'exact payloads, re-listen, drained SIGTERM stop')


def sigint_stop(h):
    h.write_config('server-base', base_config(h))
    state_dir = h.path / 'native-state-sigint'
    state_dir.mkdir()
    supervisor = Actor(h, 'native-sigint', supervisor_command(h, 1, state_dir))
    h.wait_line(supervisor, 'listener_ready index=0', 15)
    supervisor.proc.send_signal(signal.SIGINT)
    h.until(lambda: supervisor.proc.poll() is not None, 30, 'supervisor SIGINT deadline')
    require(supervisor.proc.returncode == 0, 'supervisor did not stop cleanly on SIGINT')
    for port in (MUX_LISTEN, LANE0_PORT, MEDIA0_PORT):
        require(port_released(port), f'SIGINT stop left port {port} bound')
    require(state_empty(state_dir), 'SIGINT stop left owned temporary configuration')
    print('ok: SIGINT stop reaps children, releases ports and removes owned configuration')


def child_failure(h):
    holder = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        holder.bind((LOOP, MEDIA0_PORT))
        h.write_config('server-base', base_config(h))
        state_dir = h.path / 'native-state-failure'
        state_dir.mkdir()
        supervisor = Actor(h, 'native-supervisor-failed', supervisor_command(h, 1, state_dir))
        h.wait_line(supervisor, 'relay_first_listeners_started', 10)
        # The lane's real local_port_bind failure must be recognized from the
        # shared-runtime record; the supervisor reports failure and drains both
        # owned children instead of carrying traffic.
        h.until(lambda: supervisor.proc.poll() is not None, 20, 'supervisor failure deadline')
        require(supervisor.proc.returncode != 0 and supervisor.has('relay_first_server_failed'),
                'supervisor did not report the shared lane failure')
        require(port_released(MUX_LISTEN), 'failed supervisor left the mux port bound')
        require(port_released(LANE0_PORT), 'failed supervisor left the runtime lane port bound')
        require(state_empty(state_dir), 'failed supervisor left owned temporary configuration')
    finally:
        holder.close()
    print('ok: real child failure record recognized; both owned children drained')


def partial_startup(h):
    h.write_config('server-base', base_config(h))
    state_dir = h.path / 'native-state-partial'
    state_dir.mkdir()
    # The mux binary as the runtime argument: a native child that exits
    # immediately after the real mux already started. The supervisor must
    # detect the exit, drain the surviving child, release the mux port and
    # remove owned configuration.
    command = supervisor_command(h, 1, state_dir)
    command[command.index('--runtime') + 1] = str(h.build / 'wgtw_parallel_mux')
    supervisor = Actor(h, 'native-supervisor-partial', command)
    h.until(lambda: supervisor.proc.poll() is not None, 20, 'partial startup deadline')
    require(supervisor.proc.returncode != 0 and supervisor.has('relay_first_server_failed'),
            'supervisor did not report the partial startup')
    require(port_released(MUX_LISTEN), 'partial startup left the mux port bound')
    require(state_empty(state_dir), 'partial startup left owned temporary configuration')
    print('ok: partial startup detected; surviving child drained and ports released')


def partial_config_write(h):
    """Real partial config-write failure under a child-only 8-byte file ceiling.

    The supervisor creates lane-0.cfg, writes a partial prefix, then its own
    write fails. It must remove the partially created file and its owned
    temporary directory, keep the lane_configuration diagnostic, launch no
    children, and exit with the plain failure marker.
    """
    h.write_config('server-base', base_config(h))
    state_dir = h.path / 'native-state-config'
    state_dir.mkdir()
    supervisor = Actor(h, 'native-supervisor-config', supervisor_command(h, 1, state_dir),
                       preexec=fsize_limited)
    h.until(lambda: supervisor.proc.poll() is not None, 10, 'config write failure deadline')
    require(supervisor.proc.returncode != 0, 'partial config write did not fail the supervisor')
    require(supervisor.has('relay_first_server_failed reason=lane_configuration'),
            'supervisor did not report the lane configuration failure')
    require(not any('cleanup=incomplete' in line for line in supervisor.lines),
            'partial config write left unowned files behind')
    require(not supervisor.has('relay_first_listeners_started'),
            'supervisor launched children despite the config failure')
    require(not port_occupied(MUX_LISTEN), 'config failure still launched the mux')
    require(state_empty(state_dir), 'config failure left owned temporary configuration')
    print('ok: partial config write removed owned files; failure reported without incomplete cleanup')


def profile_rejection(h):
    h.write_config('server-base', base_config(h))
    loose = h.path / 'server-base.cfg'
    loose.chmod(0o644)
    state_dir = h.path / 'native-state-profile'
    state_dir.mkdir()
    supervisor = Actor(h, 'native-supervisor-loose', supervisor_command(h, 1, state_dir))
    h.until(lambda: supervisor.proc.poll() is not None, 10, 'loose profile deadline')
    require(supervisor.proc.returncode != 0 and supervisor.has('relay_first_server_failed'),
            'loose profile was not rejected')
    require(not port_occupied(MUX_LISTEN), 'rejected profile still launched the mux')
    # Duplicate keys are a profile-syntax rejection before any launch.
    duplicate = h.path / 'server-duplicate.cfg'
    body = (h.path / 'server-base.cfg').read_text()
    duplicate.write_text(body + body.splitlines()[0] + '\n')
    duplicate.chmod(0o600)
    command = supervisor_command(h, 1, state_dir)
    command[command.index('--config') + 1] = str(duplicate)
    supervisor = Actor(h, 'native-supervisor-duplicate', command)
    h.until(lambda: supervisor.proc.poll() is not None, 10, 'duplicate profile deadline')
    require(supervisor.proc.returncode != 0 and supervisor.has('relay_first_server_failed'),
            'duplicate profile key was not rejected')
    require(state_empty(state_dir), 'rejected profile created temporary configuration')
    # Out-of-range lane counts are usage errors.
    for lanes in ('0', '61'):
        command = supervisor_command(h, 1, state_dir)
        command[command.index('--lanes') + 1] = lanes
        supervisor = Actor(h, 'native-supervisor-lanes' + lanes, command)
        h.until(lambda: supervisor.proc.poll() is not None, 10, 'lane bounds deadline')
        require(supervisor.proc.returncode == 2, f'lanes={lanes} was not a usage error')
    print('ok: protected profile, duplicate keys and lane bounds rejected before any launch')


def two_lane_mapping(h):
    h.write_config('server-base', base_config(h))
    state_dir = h.path / 'native-state-two'
    state_dir.mkdir()
    supervisor = Actor(h, 'native-supervisor-two', supervisor_command(h, 2, state_dir))
    h.wait_line(supervisor, 'listener_ready index=0', 15)
    h.wait_line(supervisor, 'listener_ready index=1', 15)
    # Both lanes hold their fixed mapped ports; unmapped neighbors (39400 and
    # 39214's siblings) stay free and the mux peer port remains fixture-owned.
    for port in (MUX_LISTEN, LANE0_PORT, LANE1_PORT, MEDIA0_PORT, MEDIA1_PORT):
        require(port_occupied(port), f'lane mapping did not occupy port {port}')
    require(not port_occupied(39400), 'supervisor occupied unmapped port 39400')
    require(not port_occupied(39215), 'supervisor occupied unmapped port 39215')
    control = h.start_turn()
    cc = h.config('client', control)
    cc.update(server_media_port=MEDIA0_PORT, relay_first='on')
    client = h.launch('client', h.write_config('client', cc))
    h.wait_line(client, 'media_ready', 20)
    # Admission is per lane: only lane 0 activates.
    h.wait_line(supervisor, 'lane_admitted index=0 active=1', 10)
    server_wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        server_wire.bind((LOOP, MUX_PEER))
        server_wire.setblocking(False)
        exchange(h, server_wire)
    finally:
        server_wire.close()
    relisten_mark = len(supervisor.lines)
    client.send('stop')
    h.finish(client)
    wait_new_line(h, supervisor, 'listener_ready index=0', relisten_mark, 30)
    stop_supervisor(h, supervisor, (MUX_LISTEN, LANE0_PORT, LANE1_PORT, MEDIA0_PORT, MEDIA1_PORT),
                    state_dir)
    print('ok: two-lane port mapping, per-lane admission isolation, exact payloads, clean stop')


def exchange_mux(h, wg, server_wire):
    """Exact payloads both directions through both real muxes.

    The fixture WireGuard endpoints only ever exchange with the muxes' stable
    listen ports: client WG (39202) talks to the client mux (39201), the server
    WG (39212) to the supervisor's mux (39211), and each delivered packet must
    carry that stable source endpoint.
    """
    for size in (1, 2, 1178):
        for source, destination, target, expected, seed in (
                (wg, CLIENT_MUX_LISTEN, server_wire, MUX_LISTEN, 51),
                (server_wire, MUX_LISTEN, wg, CLIENT_MUX_LISTEN, 58)):
            payload = bytes((i * 17 + seed) & 255 for i in range(size))
            source.sendto(payload, (LOOP, destination))
            found = []

            def receive():
                try:
                    found.append(target.recvfrom(2048))
                except (BlockingIOError, ConnectionRefusedError):
                    pass
                return bool(found)

            h.until(receive, 3, f'{size}-byte payload delivery deadline')
            require(found[0] == (payload, (LOOP, expected)),
                    'payload bytes or stable mux source endpoint mismatch')


def quiet_window(h, actor, prefixes, message, duration=0.8):
    """Bounded no-event window over records emitted during the window only.

    A gated lane must not allocate or start media; records from before the
    window (such as lane 0's original relay_ready) are excluded.
    """
    start = len(actor.lines)
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        h.pump(0.05)
        for prefix in prefixes:
            require(not any(line.startswith(prefix) for line in actor.lines[start:]),
                    message)


def lane_counters(h, client):
    """Poll shared-client status until both lanes prove srtp traffic both ways."""
    deadline = time.monotonic() + 6
    stats = {}
    while time.monotonic() < deadline:
        offset = len(client.lines)
        client.send('status')
        h.until(lambda: sum(1 for line in client.lines[offset:]
                            if line.startswith('lane_status index=')) >= 2, 3,
                'shared client did not report both lane status records')
        for line in client.lines[offset:]:
            if line.startswith('lane_status index='):
                parts = line.split()
                stats[parts[1].split('=')[1]] = dict(
                    part.split('=', 1) for part in parts[2:] if '=' in part)
        if all(index in stats and int(stats[index].get('protected', '0')) >= 1 and
               int(stats[index].get('received', '0')) >= 1 for index in ('0', '1')):
            return stats
        h.pump(0.05)
    raise RuntimeError('lane counters did not prove both lanes carried traffic')


def shared_two_lanes(h):
    """Two simultaneous lanes of one real shared client behind the native supervisor.

    Operator topology and sequences: client mux listens on the fixed WireGuard
    endpoint and forwards to peer 39202; each client lane binds local_port(i)
    toward the mux; lanes activate on media_ready; disable() downs the mux lane
    then issues stop_lane; repair re-runs the route gate. The harness plays the
    WireGuard endpoints on both sides (39202 client, 39212 server) through the
    two real muxes.
    """
    control = h.start_turn()
    h.write_config('server-base', base_config(h))
    state_dir = h.path / 'native-state-shared-two'
    state_dir.mkdir()
    supervisor = Actor(h, 'native-supervisor-two-shared', supervisor_command(h, 2, state_dir))
    h.wait_line(supervisor, 'listener_ready index=0', 15)
    h.wait_line(supervisor, 'listener_ready index=1', 15)
    client_mux = Actor(h, 'client-mux', [str(h.build / 'wgtw_parallel_mux'), '--listen',
        str(CLIENT_MUX_LISTEN), '--peer', str(CLIENT_MUX_PEER),
        '--lane', str(CLIENT_LANE0_PORT), '--lane', str(CLIENT_LANE1_PORT)])
    h.wait_line(client_mux, 'ready', 10)
    lane_paths = [h.write_config(f'client-shared-lane{i}',
                                 dict(h.config('client', control),
                                      server_media_port=MEDIA0_PORT if i == 0 else MEDIA1_PORT,
                                      relay_first='on', network_mode='external',
                                      route_handshake='on',
                                      local_bind_port=CLIENT_LANE0_PORT if i == 0 else CLIENT_LANE1_PORT,
                                      wg_peer_port=CLIENT_MUX_LISTEN))
                  for i in range(2)]
    client = Actor(h, 'shared-client-two', [str(h.build / 'wgtw_shared_runtime'), 'client',
        '--config', str(lane_paths[0]), '--config', str(lane_paths[1])])
    client_pid, supervisor_pid = client.proc.pid, supervisor.proc.pid
    # Both lanes gate TURN dialing independently before any route acknowledgment.
    h.wait_line(client, 'lane_turn_control index=0 ' + LOOP, 10)
    h.wait_line(client, 'lane_turn_control index=1 ' + LOOP, 10)
    quiet_window(h, client, ('lane_relay_ready', 'lane_media_ready'),
                 'a gated lane allocated or started media before its route acknowledgment')
    client.send('route_ready 0')
    client.send('route_ready 1')
    relay0 = h.wait_line(client, 'lane_relay_ready index=0 ', 20)
    relay1 = h.wait_line(client, 'lane_relay_ready index=1 ', 20)
    require(relay0.split()[3] != relay1.split()[3], 'both lanes shared one TURN allocation')
    h.wait_line(client, 'lane_media_ready index=0', 20)
    h.wait_line(client, 'lane_media_ready index=1', 20)
    # The operator activates each client mux lane on its media_ready.
    client_mux.send('up %d' % CLIENT_LANE0_PORT)
    client_mux.send('up %d' % CLIENT_LANE1_PORT)
    h.wait_line(supervisor, 'lane_admitted index=0 active=', 10)
    h.wait_line(supervisor, 'lane_admitted index=1 active=', 10)
    require(any(line.endswith('active=2') for line in supervisor.lines
                if line.startswith('lane_admitted')),
            'both server lanes were not simultaneously admitted')
    wg = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        wg.bind((LOOP, CLIENT_MUX_PEER))
        server_wire.bind((LOOP, MUX_PEER))
        wg.setblocking(False)
        server_wire.setblocking(False)
        exchange_mux(h, wg, server_wire)
        stats = lane_counters(h, client)
        # Operator disable(): mux lane down first, then stop_lane; lane 1 stays live.
        server_mark = len(supervisor.lines)
        client_mux.send('down %d' % CLIENT_LANE0_PORT)
        client.send('stop_lane 0')
        h.wait_line(client, 'lane_closing index=0', 10)
        # Server lane 0 returns to listening; the supervisor deactivates its mux lane.
        wait_new_line(h, supervisor, 'listener_ready index=0', server_mark, 30)
        require(client.proc.pid == client_pid and supervisor.proc.pid == supervisor_pid,
                'stop_lane replaced a shared process instead of its lane')
        exchange_mux(h, wg, server_wire)
        # Operator repair(): the repaired lane repeats the route-ready gate and
        # produces genuinely new relay and media readiness records.
        repair_mark = len(client.lines)
        client.send('repair 0')
        wait_new_line(h, client, 'lane_turn_control index=0', repair_mark, 10)
        quiet_window(h, client, ('lane_relay_ready index=0',),
                     'repaired lane 0 allocated TURN before its route acknowledgment')
        client.send('route_ready 0')
        wait_new_line(h, client, 'lane_relay_ready index=0 ', repair_mark, 20)
        wait_new_line(h, client, 'lane_media_ready index=0', repair_mark, 20)
        client_mux.send('up %d' % CLIENT_LANE0_PORT)
        wait_new_line(h, supervisor, 'lane_admitted index=0 active=2', server_mark, 20)
        exchange_mux(h, wg, server_wire)
        stats = lane_counters(h, client)
        require(int(stats['0'].get('protected', '0')) >= 1 and int(stats['0'].get('received', '0')) >= 1,
                'repaired lane 0 did not carry traffic again')
        require(int(stats['1'].get('protected', '0')) >= 1 and int(stats['1'].get('received', '0')) >= 1,
                'lane 1 did not keep carrying traffic across the repair')
        require(client.proc.pid == client_pid and supervisor.proc.pid == supervisor_pid,
                'repair replaced a shared process instead of its lane')
    finally:
        wg.close()
        server_wire.close()
    # Clean global stop: both lanes drain, both muxes exit, ports and configs release.
    client.send('stop')
    h.until(lambda: client.proc.poll() is not None, 30, 'shared two-lane shutdown deadline')
    require(client.proc.returncode == 0, 'shared client did not stop cleanly')
    require(client.has('lane_closed index=0 drained=1') and client.has('lane_closed index=1 drained=1'),
            'shared client did not drain both lanes')
    client_mux.send('stop')
    h.until(lambda: client_mux.proc.poll() is not None, 15, 'client mux shutdown deadline')
    require(client_mux.proc.returncode == 0, 'client mux did not stop cleanly')
    stop_supervisor(h, supervisor, (MUX_LISTEN, LANE0_PORT, LANE1_PORT, MEDIA0_PORT, MEDIA1_PORT),
                    state_dir)
    for port in (CLIENT_MUX_LISTEN, CLIENT_MUX_PEER, CLIENT_LANE0_PORT, CLIENT_LANE1_PORT):
        require(port_released(port), f'two-lane topology left port {port} bound')
    print('ok: two simultaneous shared-client lanes with independent readiness, both lane counters, '
          'stop/repair of lane 0 while lane 1 carried exact payloads, clean global stop')


def status_snapshot(h, client, expected_lanes, message):
    """One full shared-client status round: {index: {counter: value}}."""
    offset = len(client.lines)
    client.send('status')
    h.until(lambda: sum(1 for line in client.lines[offset:]
                        if line.startswith('lane_status index=')) >= expected_lanes, 15, message)
    stats = {}
    for line in client.lines[offset:]:
        if line.startswith('lane_status index='):
            parts = line.split()
            stats[int(parts[1].split('=')[1])] = dict(
                part.split('=', 1) for part in parts[2:] if '=' in part)
    return stats


def require_deltas(h, client, base, expected, message, deadline=30):
    """Poll status until every lane's app_in and delivered delta is exact.

    app_in counts WG datagrams received from the mux (uplink payload);
    delivered counts datagrams whose send toward the mux completed (downlink
    payload). Both exclude TURN/DTLS control traffic. Rounds are bounded so a
    non-converging check fails clearly instead of flooding the fixture log.
    """
    end = time.monotonic() + deadline
    for _ in range(12):
        stats = status_snapshot(h, client, len(base), message)
        if len(stats) == len(base) and all(
                int(stats[i].get('app_in', '0')) - int(base[i].get('app_in', '0')) == expected[i]
                and int(stats[i].get('delivered', '0')) - int(base[i].get('delivered', '0')) == expected[i]
                for i in base):
            return stats
        if time.monotonic() >= end:
            break
        h.pump(0.15)
    raise RuntimeError(message)


def bulk_round(h, wg, server_wire, count, after_size=None):
    """count payloads per size in each direction through the stable mux endpoints.

    The mux scheduler rotates strictly across active lanes, so count rounds of
    count packets give every active lane exactly one packet per size and
    direction.
    """
    for size in (1, 2, 1178):
        for source, destination, target, expected, seed in (
                (wg, CLIENT_MUX_LISTEN, server_wire, MUX_LISTEN, 51),
                (server_wire, MUX_LISTEN, wg, CLIENT_MUX_LISTEN, 58)):
            payload = bytes((i * 17 + seed) & 255 for i in range(size))
            for n in range(count):
                source.sendto(payload, (LOOP, destination))
                found = []

                def receive():
                    try:
                        found.append(target.recvfrom(2048))
                    except (BlockingIOError, ConnectionRefusedError):
                        pass
                    return bool(found)

                h.until(receive, 3, f'{size}-byte payload {n} delivery deadline')
                require(found[0] == (payload, (LOOP, expected)),
                        'payload bytes or stable mux source endpoint mismatch')
        if after_size is not None:
            after_size(size)


def checked_bulk_round(h, client, wg, server_wire, base, active, message):
    """Check each packet size separately; stopped lanes must stay unchanged."""
    expected = {index: int(index in active) for index in base}

    def after_size(size):
        nonlocal base
        base = require_deltas(h, client, base, expected, f'{message}: {size}-byte payloads')

    bulk_round(h, wg, server_wire, len(active), after_size=after_size)
    return base


def native_pids():
    """Live process identities from the process table, not stored Popen fields."""
    result = {}
    for name, pattern in (('supervisor', 'wgtw_relay_first_server --config'),
                          ('server_runtime', 'wgtw_shared_runtime server'),
                          ('client_runtime', 'wgtw_shared_runtime client'),
                          ('server_mux', 'wgtw_parallel_mux --listen 39211'),
                          ('client_mux', 'wgtw_parallel_mux --listen 39201')):
        found = subprocess.run(['pgrep', '-f', pattern], capture_output=True, text=True, timeout=5)
        pids = frozenset(int(pid) for pid in found.stdout.split())
        require(len(pids) == 1, f'{name} process identity is not exactly one live pid')
        result[name] = next(iter(pids))
    return result


def integrated_pids(patterns):
    """Integrated mode: no separate server mux process may exist at all."""
    result = {}
    for name, pattern in patterns:
        found = subprocess.run(['pgrep', '-f', pattern], capture_output=True, text=True, timeout=5)
        pids = frozenset(int(pid) for pid in found.stdout.split())
        require(len(pids) == 1, f'{name} process identity is not exactly one live pid')
        result[name] = next(iter(pids))
    found = subprocess.run(['pgrep', '-f', 'wgtw_parallel_mux --listen 39211'],
                           capture_output=True, text=True, timeout=5)
    require(found.stdout.strip() == '', 'a separate server mux process is running in integrated mode')
    return result


def integrated_command(h, lanes, state_dir):
    return [str(h.build / SUPERVISOR), '--config', str(h.path / 'server-base.cfg'),
            '--runtime', str(h.build / 'wgtw_shared_runtime'),
            '--lanes', str(lanes), '--state-dir', str(state_dir), '--integrated']


def shared_forty_lanes(h):
    """40 simultaneous lanes of one shared client; stop/repair one lane mid-flight.

    Operator topology at full mapping: the supervisor runs 40 server lanes on
    lane_port(i) with media 56671+i; the client mux forwards 39201->39202 with
    client lanes on local_port(i); every lane is route-gated. Lane 0 is
    acknowledged first and carries exact payloads alone; then all 40 release,
    and per-lane app_in/delivered counter deltas prove payload use of every
    lane for every size and direction. The operator's disable sequence stops
    lane 39 while exact traffic continues through the 39 healthy lanes (also
    while the repaired lane sits route-gated); repair re-gates, produces fresh
    readiness and payload delivery. Live process identities are re-checked
    from the process table.
    """
    control = h.start_turn(lifetime=180)
    h.write_config('server-base', base_config(h))
    state_dir = h.path / 'native-state-shared-40'
    state_dir.mkdir()
    lanes = 40
    supervisor = Actor(h, 'native-supervisor-40', supervisor_command(h, lanes, state_dir))
    for index in range(lanes):
        if index < 2 or index == lanes - 1:  # bounded: segment endpoints only
            h.wait_line(supervisor, f'listener_ready index={index}', 30)
    h.until(lambda: sum(1 for line in supervisor.lines
                        if line.startswith('listener_ready index=')) >= lanes, 60,
            'not all 40 server lanes reported listening')
    client_mux = Actor(h, 'client-mux-40', [str(h.build / 'wgtw_parallel_mux'), '--listen',
        str(CLIENT_MUX_LISTEN), '--peer', str(CLIENT_MUX_PEER),
        *[value for i in range(lanes) for value in ('--lane', str(client_lane_port(i)))]])
    h.wait_line(client_mux, 'ready', 10)
    lane_paths = [h.write_config(f'client-shared-40-lane{i}',
                                 dict(h.config('client', control, lifetime=120),
                                      server_media_port=media_lane_port(i), relay_first='on',
                                      network_mode='external', route_handshake='on',
                                      local_bind_port=client_lane_port(i),
                                      wg_peer_port=CLIENT_MUX_LISTEN))
                  for i in range(lanes)]
    client = Actor(h, 'shared-client-40', [str(h.build / 'wgtw_shared_runtime'), 'client',
        *[value for path in lane_paths for value in ('--config', str(path))]])
    for index in (0, 1, lanes - 1):
        h.wait_line(client, f'lane_turn_control index={index} ' + LOOP, 30)
    h.until(lambda: sum(1 for line in client.lines
                        if line.startswith('lane_turn_control index=')) >= lanes, 60,
            'not all 40 client lanes announced their gated TURN control target')
    quiet_window(h, client, ('lane_relay_ready', 'lane_media_ready'),
                 'a gated lane allocated or started media before its route acknowledgment')
    identities = native_pids()
    # Lane 0 first: exact payloads flow while lanes 1..39 stay gated.
    client.send('route_ready 0')
    relay0 = h.wait_line(client, 'lane_relay_ready index=0 ', 30)
    h.wait_line(client, 'lane_media_ready index=0', 30)
    client_mux.send('up %d' % client_lane_port(0))
    h.wait_line(supervisor, 'lane_admitted index=0 active=1', 15)
    require(sum(1 for line in client.lines if line.startswith('lane_relay_ready index=')) == 1,
            'an unacknowledged lane allocated TURN during the lane-0-only stage')
    require(sum(1 for line in supervisor.lines if line.startswith('lane_admitted')) == 1,
            'more than one server lane was admitted during the lane-0-only stage')
    wg = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        wg.bind((LOOP, CLIENT_MUX_PEER))
        server_wire.bind((LOOP, MUX_PEER))
        wg.setblocking(False)
        server_wire.setblocking(False)
        base = status_snapshot(h, client, 1, 'lane 0 status missing in the gated stage')
        require(list(base) == [0], 'a gated lane reported status in the lane-0-only stage')
        checked_bulk_round(h, client, wg, server_wire, base, {0},
                           'lane 0 did not carry exact payloads alone while others were gated')
        # Release the remaining 39 gates; every lane reaches authenticated
        # readiness with a distinct TURN allocation.
        for index in range(1, lanes):
            client.send(f'route_ready {index}')
        h.until(lambda: sum(1 for line in client.lines
                            if line.startswith('lane_relay_ready index=')) >= lanes, 120,
                'not all 40 lanes reached relay readiness')
        relayed = {int(line.split()[1].split('=')[1]): line.split()[3]
                   for line in client.lines if line.startswith('lane_relay_ready index=')}
        require(len(relayed) == lanes and len(set(relayed.values())) == lanes,
                'lanes did not hold 40 distinct TURN allocations')
        h.until(lambda: sum(1 for line in client.lines
                            if line.startswith('lane_media_ready index=')) >= lanes, 120,
                'not all 40 lanes reached authenticated media readiness')
        for index in range(lanes):
            client_mux.send('up %d' % client_lane_port(index))
        h.until(lambda: any(line.endswith('active=40') for line in supervisor.lines
                            if line.startswith('lane_admitted')), 120,
                'the supervisor did not admit all 40 server lanes')
        # Every lane carries every size in both directions: one packet per lane
        # per size per direction, proven by exact per-lane counter deltas.
        base = status_snapshot(h, client, lanes, 'full status round missing before traffic')
        checked_bulk_round(h, client, wg, server_wire, base, set(range(lanes)),
                           'counter deltas did not prove per-lane payload use for all sizes/directions')
        # Operator disable on lane 39: client mux down first, then stop_lane.
        server_mark = len(supervisor.lines)
        client_mux.send('down %d' % client_lane_port(lanes - 1))
        client.send(f'stop_lane {lanes - 1}')
        h.wait_line(client, f'lane_closing index={lanes - 1}', 15)
        wait_new_line(h, supervisor, f'listener_ready index={lanes - 1}', server_mark, 40)
        require(native_pids() == identities, 'disable changed a live process identity')
        base = status_snapshot(h, client, lanes, 'status missing while lane 39 was stopped')
        base = checked_bulk_round(h, client, wg, server_wire, base, set(range(lanes - 1)),
            'healthy lanes did not keep carrying exact payloads while lane 39 was stopped')
        # Repair re-gates the lane; traffic continues while it waits.
        repair_mark = len(client.lines)
        client.send(f'repair {lanes - 1}')
        wait_new_line(h, client, f'lane_turn_control index={lanes - 1}', repair_mark, 20)
        quiet_window(h, client, (f'lane_relay_ready index={lanes - 1}',),
                     'repaired lane 39 allocated TURN before its route acknowledgment')
        # The repaired lane has no controller until its route_ready: status
        # rounds carry only the 39 gated-off lanes.
        checked_bulk_round(h, client, wg, server_wire,
                           {i: s for i, s in base.items() if i != lanes - 1},
                           set(range(lanes - 1)),
                           'healthy lanes did not carry traffic while lane 39 was route-gated')
        client.send(f'route_ready {lanes - 1}')
        wait_new_line(h, client, f'lane_relay_ready index={lanes - 1} ', repair_mark, 60)
        wait_new_line(h, client, f'lane_media_ready index={lanes - 1}', repair_mark, 60)
        client_mux.send('up %d' % client_lane_port(lanes - 1))
        wait_new_line(h, supervisor, f'lane_admitted index={lanes - 1} active=40', server_mark, 60)
        require(native_pids() == identities, 'repair changed a live process identity')
        base = status_snapshot(h, client, lanes, 'status missing after repair')
        checked_bulk_round(h, client, wg, server_wire, base, set(range(lanes)),
                           'the repaired lane or its peers did not carry exact payloads again')
    finally:
        wg.close()
        server_wire.close()
    # Clean global stop: all lanes drain, both muxes exit, ports and configs release.
    client.send('stop')
    h.until(lambda: client.proc.poll() is not None, 60, 'shared 40-lane shutdown deadline')
    require(client.proc.returncode == 0, 'shared client did not stop cleanly')
    h.until(lambda: all(client.has(f'lane_closed index={index} drained=1')
                        for index in range(lanes)), 30,
            'not all 40 lanes reported drained closure')
    client_mux.send('stop')
    h.until(lambda: client_mux.proc.poll() is not None, 15, 'client mux shutdown deadline')
    require(client_mux.proc.returncode == 0, 'client mux did not stop cleanly')
    owned_ports = {MUX_LISTEN, MUX_PEER, CLIENT_MUX_LISTEN, CLIENT_MUX_PEER,
                   *(server_lane_port(i) for i in range(lanes)),
                   *(media_lane_port(i) for i in range(lanes)),
                   *(client_lane_port(i) for i in range(lanes))}
    stop_supervisor(h, supervisor, sorted(owned_ports), state_dir)
    print('ok: 40 simultaneous shared-client lanes with per-lane payload deltas, '
          'stop/repair of lane 39 while 39 lanes carried exact payloads, clean global stop')


def integrated_single_lane(h):
    """Integrated server mode at one lane: one child, no server mux, no lane sockets.

    The embedded mux plane owns the WG-facing socket; the former per-lane
    WG-facing port stays unbound while the lane carries exact payloads through
    the same stable endpoints.
    """
    control = h.start_turn()
    h.write_config('server-base', base_config(h))
    state_dir = h.path / 'integrated-state-1'
    state_dir.mkdir()
    supervisor = Actor(h, 'integrated-supervisor-1', integrated_command(h, 1, state_dir))
    h.wait_line(supervisor, 'listener_ready index=0', 15)
    require(not port_occupied(LANE0_PORT), 'the integrated server bound the former lane port')
    require(port_occupied(MUX_LISTEN), 'the integrated WG-facing socket is not bound')
    integrated_pids((('supervisor', 'wgtw_relay_first_server --config'),
                     ('server_runtime', 'wgtw_shared_runtime server')))
    client = h.launch('client', h.write_config('client', dict(
        h.config('client', control), server_media_port=MEDIA0_PORT, relay_first='on')))
    h.wait_line(client, 'media_ready', 20)
    h.wait_line(supervisor, 'lane_admitted index=0 active=1', 10)
    server_wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        server_wire.bind((LOOP, MUX_PEER))
        server_wire.setblocking(False)
        exchange(h, server_wire)
    finally:
        server_wire.close()
    relisten_mark = len(supervisor.lines)
    client.send('stop')
    h.finish(client)
    wait_new_line(h, supervisor, 'listener_ready index=0', relisten_mark, 30)
    require(not port_occupied(LANE0_PORT), 'the integrated server bound the former lane port late')
    supervisor.proc.terminate()
    h.until(lambda: supervisor.proc.poll() is not None, 30, 'integrated supervisor deadline')
    require(supervisor.proc.returncode == 0, 'integrated supervisor did not stop cleanly')
    for port in (MUX_LISTEN, MEDIA0_PORT):
        require(port_released(port), f'integrated server left port {port} bound')
    require(state_empty(state_dir), 'integrated supervisor left owned temporary configuration')
    print('ok: integrated single lane — one child, no server mux, unbound lane port, '
          'exact payloads, re-listen, clean stop')


def integrated_usage_rejection(h):
    for number, endpoint in enumerate(('1234x:39212', '39211:1234x',
                                       '39211:39211', '1023:39212', '39211:0')):
        actor = Actor(h, f'integrated-usage-{number}',
                      [str(h.build / 'wgtw_shared_runtime'), 'server', '--integrated', endpoint,
                       '--config', str(h.path / 'unused.cfg')])
        h.until(lambda: actor.proc.poll() is not None, 5, 'integrated CLI rejection deadline')
        require(actor.proc.returncode == 2, f'invalid integrated endpoint accepted: {endpoint}')
    # The client pacing option exists only with --integrated and only for the
    # client role; the server keeps its supervisor's deployment profile.
    for number, command in enumerate((
            ['client', '--integrated-pacing'],
            ['client', '--integrated-pacing', 'turbo'],
            ['client', '--integrated-pacing', 'paced'],
            ['server', '--integrated', '39211:39212', '--integrated-pacing', 'paced'],
            ['client', '--integrated', '39201:39201'])):
        actor = Actor(h, f'integrated-pacing-usage-{number}',
                      [str(h.build / 'wgtw_shared_runtime'), *command,
                       '--config', str(h.path / 'unused.cfg')])
        h.until(lambda: actor.proc.poll() is not None, 5, 'pacing CLI rejection deadline')
        require(actor.proc.returncode == 2, f'invalid pacing usage accepted: {command}')
    print('ok: integrated endpoints and pacing flags require explicit, valid usage')


def integrated_forty_lanes(h):
    """40 integrated server lanes; first-lane-only startup; one-lane repair mid-flight.

    The client side is unchanged (its own mux and shared client); the server
    runs as one integrated child whose embedded plane schedules all lanes.
    First-lane-only startup, per-lane payload deltas for every size/direction,
    client-lane stop/repair of lane 39 with 39 peers carrying payloads, live
    process identities without any server mux process, and a full drain.
    """
    control = h.start_turn(lifetime=180)
    h.write_config('server-base', base_config(h))
    state_dir = h.path / 'integrated-state-40'
    state_dir.mkdir()
    lanes = 40
    supervisor = Actor(h, 'integrated-supervisor-40', integrated_command(h, lanes, state_dir))
    h.until(lambda: sum(1 for line in supervisor.lines
                        if line.startswith('listener_ready index=')) >= lanes, 90,
            'not all 40 integrated lanes reported listening')
    for lane_port in (server_lane_port(index) for index in range(lanes)):
        require(not port_occupied(lane_port), f'integrated server bound former lane port {lane_port}')
    client_mux = Actor(h, 'client-mux-i40', [str(h.build / 'wgtw_parallel_mux'), '--listen',
        str(CLIENT_MUX_LISTEN), '--peer', str(CLIENT_MUX_PEER),
        *[value for i in range(lanes) for value in ('--lane', str(client_lane_port(i)))]])
    h.wait_line(client_mux, 'ready', 10)
    lane_paths = [h.write_config(f'client-integrated-40-lane{i}',
                                 dict(h.config('client', control, lifetime=120),
                                      server_media_port=media_lane_port(i), relay_first='on',
                                      network_mode='external', route_handshake='on',
                                      local_bind_port=client_lane_port(i),
                                      wg_peer_port=CLIENT_MUX_LISTEN))
                  for i in range(lanes)]
    client = Actor(h, 'shared-client-i40', [str(h.build / 'wgtw_shared_runtime'), 'client',
        *[value for path in lane_paths for value in ('--config', str(path))]])
    for index in (0, 1, lanes - 1):
        h.wait_line(client, f'lane_turn_control index={index} ' + LOOP, 30)
    h.until(lambda: sum(1 for line in client.lines
                        if line.startswith('lane_turn_control index=')) >= lanes, 60,
            'not all 40 client lanes announced their gated TURN control target')
    quiet_window(h, client, ('lane_relay_ready', 'lane_media_ready'),
                 'a gated lane allocated or started media before its route acknowledgment')
    identities = integrated_pids((('supervisor', 'wgtw_relay_first_server --config'),
                                  ('server_runtime', 'wgtw_shared_runtime server'),
                                  ('client_runtime', 'wgtw_shared_runtime client'),
                                  ('client_mux', 'wgtw_parallel_mux --listen 39201')))
    # First lane only: exact payloads while the other 39 provably stay gated.
    client.send('route_ready 0')
    h.wait_line(client, 'lane_relay_ready index=0 ', 30)
    h.wait_line(client, 'lane_media_ready index=0', 30)
    client_mux.send('up %d' % client_lane_port(0))
    h.wait_line(supervisor, 'lane_admitted index=0 active=1', 15)
    require(sum(1 for line in client.lines if line.startswith('lane_relay_ready index=')) == 1,
            'an unacknowledged lane allocated TURN during the lane-0-only stage')
    require(sum(1 for line in supervisor.lines if line.startswith('lane_admitted')) == 1,
            'more than one integrated lane was admitted during the lane-0-only stage')
    wg = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        wg.bind((LOOP, CLIENT_MUX_PEER))
        server_wire.bind((LOOP, MUX_PEER))
        wg.setblocking(False)
        server_wire.setblocking(False)
        base = status_snapshot(h, client, 1, 'lane 0 status missing in the gated stage')
        require(list(base) == [0], 'a gated lane reported status in the lane-0-only stage')
        checked_bulk_round(h, client, wg, server_wire, base, {0},
                           'lane 0 did not carry exact payloads alone while others were gated')
        for index in range(1, lanes):
            client.send(f'route_ready {index}')
        h.until(lambda: sum(1 for line in client.lines
                            if line.startswith('lane_relay_ready index=')) >= lanes, 120,
                'not all 40 lanes reached relay readiness')
        relayed = {int(line.split()[1].split('=')[1]): line.split()[3]
                   for line in client.lines if line.startswith('lane_relay_ready index=')}
        require(len(relayed) == lanes and len(set(relayed.values())) == lanes,
                'lanes did not hold 40 distinct TURN allocations')
        h.until(lambda: sum(1 for line in client.lines
                            if line.startswith('lane_media_ready index=')) >= lanes, 120,
                'not all 40 lanes reached authenticated media readiness')
        for index in range(lanes):
            client_mux.send('up %d' % client_lane_port(index))
        h.until(lambda: any(line.endswith('active=40') for line in supervisor.lines
                            if line.startswith('lane_admitted')), 120,
                'the supervisor did not admit all 40 integrated lanes')
        base = status_snapshot(h, client, lanes, 'full status round missing before traffic')
        checked_bulk_round(h, client, wg, server_wire, base, set(range(lanes)),
                           'counter deltas did not prove per-lane payload use for all sizes/directions')
        require(integrated_pids((('supervisor', 'wgtw_relay_first_server --config'),
                                 ('server_runtime', 'wgtw_shared_runtime server'),
                                 ('client_runtime', 'wgtw_shared_runtime client'),
                                 ('client_mux', 'wgtw_parallel_mux --listen 39201'))) == identities,
                'full traffic changed a live process identity')
        # Operator disable on client lane 39; the integrated lane re-listens and
        # deactivates in-process while the other 39 carry exact payloads.
        server_mark = len(supervisor.lines)
        client_mux.send('down %d' % client_lane_port(lanes - 1))
        client.send(f'stop_lane {lanes - 1}')
        h.wait_line(client, f'lane_closing index={lanes - 1}', 15)
        wait_new_line(h, supervisor, f'listener_ready index={lanes - 1}', server_mark, 40)
        require(integrated_pids((('supervisor', 'wgtw_relay_first_server --config'),
                                 ('server_runtime', 'wgtw_shared_runtime server'),
                                 ('client_runtime', 'wgtw_shared_runtime client'),
                                 ('client_mux', 'wgtw_parallel_mux --listen 39201'))) == identities,
                'disable changed a live process identity')
        base = status_snapshot(h, client, lanes, 'status missing while lane 39 was stopped')
        base = checked_bulk_round(h, client, wg, server_wire, base, set(range(lanes - 1)),
            'healthy lanes did not keep carrying exact payloads while lane 39 was stopped')
        repair_mark = len(client.lines)
        client.send(f'repair {lanes - 1}')
        wait_new_line(h, client, f'lane_turn_control index={lanes - 1}', repair_mark, 20)
        quiet_window(h, client, (f'lane_relay_ready index={lanes - 1}',),
                     'repaired lane 39 allocated TURN before its route acknowledgment')
        checked_bulk_round(h, client, wg, server_wire,
                           {i: s for i, s in base.items() if i != lanes - 1},
                           set(range(lanes - 1)),
                           'healthy lanes did not carry traffic while lane 39 was route-gated')
        client.send(f'route_ready {lanes - 1}')
        wait_new_line(h, client, f'lane_relay_ready index={lanes - 1} ', repair_mark, 60)
        wait_new_line(h, client, f'lane_media_ready index={lanes - 1}', repair_mark, 60)
        client_mux.send('up %d' % client_lane_port(lanes - 1))
        wait_new_line(h, supervisor, f'lane_admitted index={lanes - 1} active=40', server_mark, 60)
        require(integrated_pids((('supervisor', 'wgtw_relay_first_server --config'),
                                 ('server_runtime', 'wgtw_shared_runtime server'),
                                 ('client_runtime', 'wgtw_shared_runtime client'),
                                 ('client_mux', 'wgtw_parallel_mux --listen 39201'))) == identities,
                'repair changed a live process identity')
        base = status_snapshot(h, client, lanes, 'status missing after repair')
        checked_bulk_round(h, client, wg, server_wire, base, set(range(lanes)),
                           'the repaired lane or its peers did not carry exact payloads again')
    finally:
        wg.close()
        server_wire.close()
    client.send('stop')
    h.until(lambda: client.proc.poll() is not None, 60, 'integrated 40-lane shutdown deadline')
    require(client.proc.returncode == 0, 'shared client did not stop cleanly')
    h.until(lambda: all(client.has(f'lane_closed index={index} drained=1')
                        for index in range(lanes)), 30,
            'not all 40 lanes reported drained closure')
    client_mux.send('stop')
    h.until(lambda: client_mux.proc.poll() is not None, 15, 'client mux shutdown deadline')
    require(client_mux.proc.returncode == 0, 'client mux did not stop cleanly')
    owned_ports = {MUX_LISTEN, MUX_PEER, CLIENT_MUX_LISTEN, CLIENT_MUX_PEER,
                   *(server_lane_port(i) for i in range(lanes)),
                   *(media_lane_port(i) for i in range(lanes)),
                   *(client_lane_port(i) for i in range(lanes))}
    supervisor.proc.terminate()
    h.until(lambda: supervisor.proc.poll() is not None, 40, 'integrated supervisor deadline')
    require(supervisor.proc.returncode == 0, 'integrated supervisor did not stop cleanly')
    for port in sorted(owned_ports):
        require(port_released(port), f'integrated server left port {port} bound')
    require(state_empty(state_dir), 'integrated supervisor left owned temporary configuration')
    print('ok: 40 integrated lanes — first-lane-only startup, per-lane deltas, '
          'stop/repair of lane 39 with 39 peers live, no server mux process, clean global stop')


def no_mux_processes():
    """Integrated client and server roles: no mux process may exist at all."""
    for port in (CLIENT_MUX_LISTEN, MUX_LISTEN):
        found = subprocess.run(['pgrep', '-f', f'wgtw_parallel_mux --listen {port}'],
                               capture_output=True, text=True, timeout=5)
        require(found.stdout.strip() == '', f'a separate mux process is running on port {port}')


def integrated_client_command(h, lane_paths, paced=False):
    command = [str(h.build / 'wgtw_shared_runtime'), 'client',
               '--integrated', f'{CLIENT_MUX_LISTEN}:{CLIENT_MUX_PEER}']
    if paced:
        command += ['--integrated-pacing', 'paced']
    for path in lane_paths:
        command += ['--config', str(path)]
    return command


def mux_snapshot(h, client):
    mark = len(client.lines)
    client.send('mux_status')
    line = wait_new_line(h, client, 'mux_status ', mark, 10)
    return json.loads(line[len('mux_status '):])


def integrated_lane_config(h, control, index, lifetime=60):
    """Operator lane wiring with the plane owning 39201/39202: the former lane
    port stays an identity only and wg_peer_port remains the stable endpoint."""
    return h.write_config(f'integrated-client-lane{index}',
                          dict(h.config('client', control, lifetime=lifetime),
                               server_media_port=media_lane_port(index), relay_first='on',
                               network_mode='external', route_handshake='on',
                               local_bind_port=client_lane_port(index),
                               wg_peer_port=CLIENT_MUX_LISTEN))


def integrated_client_single_lane(h):
    """Integrated client and server at one lane: two children, zero muxes.

    The shared client embeds the client mux plane on 39201/39202; the former
    client lane port stays an unbound identity. The mux_status record must be
    routed through the shared process, exact payloads flow both directions,
    and a clean stop drains and releases every owned port.
    """
    control = h.start_turn()
    h.write_config('server-base', base_config(h))
    state_dir = h.path / 'integrated-client-state-1'
    state_dir.mkdir()
    supervisor = Actor(h, 'integrated-client-supervisor-1', integrated_command(h, 1, state_dir))
    h.wait_line(supervisor, 'listener_ready index=0', 15)
    require(not port_occupied(LANE0_PORT), 'the integrated server bound the former lane port')
    require(port_occupied(MUX_LISTEN), 'the integrated server WG-facing socket is not bound')
    client = Actor(h, 'integrated-client-1', integrated_client_command(
        h, [integrated_lane_config(h, control, 0)]))
    h.wait_line(client, 'lane_turn_control index=0 ' + LOOP, 30)
    # The operator's route-ready acknowledgment releases the gated TURN dial.
    client.send('route_ready 0')
    h.wait_line(client, 'lane_relay_ready index=0 ', 30)
    h.wait_line(client, 'lane_media_ready index=0', 30)
    require(mux_snapshot(h, client)['active'] == [],
            'integrated client enabled payload delivery before the operator up command')
    require(not port_occupied(CLIENT_LANE0_PORT), 'the integrated client bound the former lane port')
    require(port_occupied(CLIENT_MUX_LISTEN), 'the integrated client WG-facing socket is not bound')
    no_mux_processes()
    # The plane's status record is routed through the shared process; the
    # client default is the standalone client mux's unpaced profile.
    wg = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        wg.bind((LOOP, CLIENT_MUX_PEER))
        server_wire.bind((LOOP, MUX_PEER))
        wg.setblocking(False)
        server_wire.setblocking(False)
        base = status_snapshot(h, client, 1, 'lane 0 status missing before traffic')
        require(list(base) == [0], 'unexpected lane reported status')
        wg.sendto(b'operator-gate-probe', (LOOP, CLIENT_MUX_LISTEN))
        deadline = time.monotonic() + 0.15
        while time.monotonic() < deadline:
            h.pump(0.03)
        gated = status_snapshot(h, client, 1, 'gated lane status missing')
        require(gated[0]['app_in'] == base[0]['app_in'],
                'WG payload reached a lane before explicit operator admission')
        try:
            unexpected = server_wire.recvfrom(2048)
        except BlockingIOError:
            unexpected = None
        require(unexpected is None, 'WG payload crossed the relay before operator admission')
        client.send('mux_up 0')
        status = mux_snapshot(h, client)
        require(status['active'] == [CLIENT_LANE0_PORT] and
                status['pace']['bytes_per_second'] == 0,
                'explicit client admission did not preserve the unpaced profile')
        exchange_mux(h, wg, server_wire)
        stats = status_snapshot(h, client, 1, 'lane 0 status missing after traffic')
        require(int(stats[0]['app_in']) - int(base[0]['app_in']) == 3 and
                int(stats[0]['delivered']) - int(base[0]['delivered']) == 3,
                'the single integrated lane did not carry every size in both directions')
    finally:
        wg.close()
        server_wire.close()
    client.send('stop')
    h.until(lambda: client.proc.poll() is not None, 30, 'integrated client shutdown deadline')
    require(client.proc.returncode == 0, 'integrated client did not stop cleanly')
    require(client.has('lane_bootstrap_closed index=0 joined=1') and
            client.has('lane_closed index=0 drained=1'),
            'integrated client did not drain its owned lane work')
    supervisor.proc.terminate()
    h.until(lambda: supervisor.proc.poll() is not None, 30, 'integrated supervisor deadline')
    require(supervisor.proc.returncode == 0, 'integrated supervisor did not stop cleanly')
    for port in (CLIENT_MUX_LISTEN, CLIENT_MUX_PEER, MUX_LISTEN, MUX_PEER,
                 CLIENT_LANE0_PORT, LANE0_PORT, MEDIA0_PORT):
        require(port_released(port), f'integrated one-lane topology left port {port} bound')
    require(state_empty(state_dir), 'integrated supervisor left owned temporary configuration')
    print('ok: integrated client and server at one lane — two children, no muxes, unbound '
          'lane ports, routed mux_status, exact payloads, clean stop')


def integrated_client_paced(h):
    """The operator's paced-uplink option through the integrated client plane.

    --integrated-pacing paced selects the same 247 KiB/s profile the separate
    mux received; exact payloads still flow and the routed mux_status record
    proves the paced profile is actually armed.
    """
    control = h.start_turn()
    h.write_config('server-base', base_config(h))
    state_dir = h.path / 'integrated-client-state-paced'
    state_dir.mkdir()
    supervisor = Actor(h, 'integrated-client-supervisor-paced', integrated_command(h, 1, state_dir))
    h.wait_line(supervisor, 'listener_ready index=0', 15)
    client = Actor(h, 'integrated-client-paced', integrated_client_command(
        h, [integrated_lane_config(h, control, 0)], paced=True))
    h.wait_line(client, 'lane_turn_control index=0 ' + LOOP, 30)
    client.send('route_ready 0')
    h.wait_line(client, 'lane_relay_ready index=0 ', 30)
    h.wait_line(client, 'lane_media_ready index=0', 30)
    client.send('mux_up 0')
    status = mux_snapshot(h, client)
    require(status['pace']['bytes_per_second'] == 247 * 1024,
            'the paced integrated client did not arm the 247 KiB/s profile')
    wg = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        wg.bind((LOOP, CLIENT_MUX_PEER))
        server_wire.bind((LOOP, MUX_PEER))
        wg.setblocking(False)
        server_wire.setblocking(False)
        exchange_mux(h, wg, server_wire)
    finally:
        wg.close()
        server_wire.close()
    client.send('stop')
    h.until(lambda: client.proc.poll() is not None, 30, 'paced client shutdown deadline')
    require(client.proc.returncode == 0, 'paced client did not stop cleanly')
    require(client.has('lane_closed index=0 drained=1'), 'paced client did not drain its lane')
    supervisor.proc.terminate()
    h.until(lambda: supervisor.proc.poll() is not None, 30, 'paced supervisor deadline')
    require(supervisor.proc.returncode == 0, 'paced supervisor did not stop cleanly')
    for port in (CLIENT_MUX_LISTEN, MUX_LISTEN, MEDIA0_PORT):
        require(port_released(port), f'paced topology left port {port} bound')
    require(state_empty(state_dir), 'paced supervisor left owned temporary configuration')
    print('ok: integrated client paced uplink — 247 KiB/s profile armed and exact payloads intact')


def integrated_client_capacity(h, lanes=40, paced=False):
    """Integrated client/server capacity, including first-lane gating and repair.

    First-lane-only startup with exact payloads while other lanes stay gated,
    then every lane released with distinct TURN allocations and per-lane
    app_in/delivered deltas for every size and direction. The operator's
    stop/repair sequence retires the last lane while peers carry payloads; live
    process identities are re-checked and no mux process exists at any point.
    """
    control = h.start_turn(lifetime=180)
    h.write_config('server-base', base_config(h))
    state_dir = h.path / f'integrated-client-state-{lanes}'
    state_dir.mkdir()
    supervisor = Actor(h, f'integrated-client-supervisor-{lanes}', integrated_command(h, lanes, state_dir))
    h.until(lambda: sum(1 for line in supervisor.lines
                        if line.startswith('listener_ready index=')) >= lanes, 90,
            'not all 40 integrated server lanes reported listening')
    for index in range(lanes):
        require(not port_occupied(server_lane_port(index)),
                f'integrated server bound former lane port {server_lane_port(index)}')
    lane_paths = [integrated_lane_config(h, control, index, lifetime=120) for index in range(lanes)]
    client = Actor(h, f'integrated-client-{lanes}', integrated_client_command(h, lane_paths, paced=paced))
    for index in (0, 1, lanes - 1):
        h.wait_line(client, f'lane_turn_control index={index} ' + LOOP, 30)
    h.until(lambda: sum(1 for line in client.lines
                        if line.startswith('lane_turn_control index=')) >= lanes, 60,
            'not all 40 client lanes announced their gated TURN control target')
    quiet_window(h, client, ('lane_relay_ready', 'lane_media_ready'),
                 'a gated lane allocated or started media before its route acknowledgment')
    client.send('mux_up 0')
    h.wait_line(client, 'lane_command_rejected index=0', 10)
    require(mux_snapshot(h, client)['active'] == [], 'unready lane was admitted to the client mux')
    identities = integrated_pids((('supervisor', 'wgtw_relay_first_server --config'),
                                  ('server_runtime', 'wgtw_shared_runtime server'),
                                  ('client_runtime', 'wgtw_shared_runtime client')))
    no_mux_processes()
    # First lane only: exact payloads while the other 39 provably stay gated.
    client.send('route_ready 0')
    h.wait_line(client, 'lane_relay_ready index=0 ', 30)
    h.wait_line(client, 'lane_media_ready index=0', 30)
    h.wait_line(supervisor, 'lane_admitted index=0 active=1', 15)
    require(mux_snapshot(h, client)['active'] == [], 'client admission bypassed the operator gate')
    client.send('mux_up 0')
    require(sum(1 for line in client.lines if line.startswith('lane_relay_ready index=')) == 1,
            'an unacknowledged lane allocated TURN during the lane-0-only stage')
    require(sum(1 for line in supervisor.lines if line.startswith('lane_admitted')) == 1,
            'more than one integrated lane was admitted during the lane-0-only stage')
    wg = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        wg.bind((LOOP, CLIENT_MUX_PEER))
        server_wire.bind((LOOP, MUX_PEER))
        wg.setblocking(False)
        server_wire.setblocking(False)
        base = status_snapshot(h, client, 1, 'lane 0 status missing in the gated stage')
        require(list(base) == [0], 'a gated lane reported status in the lane-0-only stage')
        checked_bulk_round(h, client, wg, server_wire, base, {0},
                           'lane 0 did not carry exact payloads alone while others were gated')
        for index in range(1, lanes):
            client.send(f'route_ready {index}')
        h.until(lambda: sum(1 for line in client.lines
                            if line.startswith('lane_relay_ready index=')) >= lanes, 120,
                'not all 40 lanes reached relay readiness')
        relayed = {int(line.split()[1].split('=')[1]): line.split()[3]
                   for line in client.lines if line.startswith('lane_relay_ready index=')}
        require(len(relayed) == lanes and len(set(relayed.values())) == lanes,
                'lanes did not hold 40 distinct TURN allocations')
        h.until(lambda: sum(1 for line in client.lines
                            if line.startswith('lane_media_ready index=')) >= lanes, 120,
                'not all 40 lanes reached authenticated media readiness')
        h.until(lambda: any(line.endswith(f'active={lanes}') for line in supervisor.lines
                            if line.startswith('lane_admitted')), 120,
                'the supervisor did not admit all 40 integrated lanes')
        for index in range(1, lanes):
            client.send(f'mux_up {index}')
        require(set(mux_snapshot(h, client)['active']) == {client_lane_port(i) for i in range(lanes)},
                'operator did not admit all 40 client lanes')
        for index in range(lanes):
            require(not port_occupied(client_lane_port(index)),
                    f'integrated client bound former lane port {client_lane_port(index)}')
        base = status_snapshot(h, client, lanes, 'full status round missing before traffic')
        checked_bulk_round(h, client, wg, server_wire, base, set(range(lanes)),
                           'counter deltas did not prove per-lane payload use for all sizes/directions')
        require(integrated_pids((('supervisor', 'wgtw_relay_first_server --config'),
                                 ('server_runtime', 'wgtw_shared_runtime server'),
                                 ('client_runtime', 'wgtw_shared_runtime client'))) == identities,
                'full traffic changed a live process identity')
        no_mux_processes()
        # Operator disable on lane 39: explicit mux-down precedes stop_lane.
        server_mark = len(supervisor.lines)
        client.send(f'mux_down {lanes - 1}')
        client.send(f'stop_lane {lanes - 1}')
        h.wait_line(client, f'lane_closing index={lanes - 1}', 15)
        wait_new_line(h, supervisor, f'listener_ready index={lanes - 1}', server_mark, 40)
        require(integrated_pids((('supervisor', 'wgtw_relay_first_server --config'),
                                 ('server_runtime', 'wgtw_shared_runtime server'),
                                 ('client_runtime', 'wgtw_shared_runtime client'))) == identities,
                'disable changed a live process identity')
        base = status_snapshot(h, client, lanes, 'status missing while lane 39 was stopped')
        base = checked_bulk_round(h, client, wg, server_wire, base, set(range(lanes - 1)),
            'healthy lanes did not keep carrying exact payloads while lane 39 was stopped')
        # Repair re-gates the lane; traffic continues while it waits.
        repair_mark = len(client.lines)
        client.send(f'repair {lanes - 1}')
        wait_new_line(h, client, f'lane_turn_control index={lanes - 1}', repair_mark, 20)
        quiet_window(h, client, (f'lane_relay_ready index={lanes - 1}',),
                     'repaired lane 39 allocated TURN before its route acknowledgment')
        checked_bulk_round(h, client, wg, server_wire,
                           {i: s for i, s in base.items() if i != lanes - 1},
                           set(range(lanes - 1)),
                           'healthy lanes did not carry traffic while lane 39 was route-gated')
        client.send(f'route_ready {lanes - 1}')
        wait_new_line(h, client, f'lane_relay_ready index={lanes - 1} ', repair_mark, 60)
        wait_new_line(h, client, f'lane_media_ready index={lanes - 1}', repair_mark, 60)
        wait_new_line(h, supervisor, f'lane_admitted index={lanes - 1} active={lanes}', server_mark, 60)
        require(client_lane_port(lanes - 1) not in mux_snapshot(h, client)['active'],
                'repaired lane reactivated before operator admission')
        require(not port_occupied(client_lane_port(lanes - 1)),
                'repaired integrated lane rebound its former hop port')
        client.send(f'mux_up {lanes - 1}')
        require(integrated_pids((('supervisor', 'wgtw_relay_first_server --config'),
                                 ('server_runtime', 'wgtw_shared_runtime server'),
                                 ('client_runtime', 'wgtw_shared_runtime client'))) == identities,
                'repair changed a live process identity')
        base = status_snapshot(h, client, lanes, 'status missing after repair')
        checked_bulk_round(h, client, wg, server_wire, base, set(range(lanes)),
                           'the repaired lane or its peers did not carry exact payloads again')
    finally:
        wg.close()
        server_wire.close()
    client.send('stop')
    h.until(lambda: client.proc.poll() is not None, 60, 'integrated client 40-lane shutdown deadline')
    require(client.proc.returncode == 0, 'integrated client did not stop cleanly')
    h.until(lambda: all(client.has(f'lane_closed index={index} drained=1')
                        for index in range(lanes)), 30,
            'not all 40 lanes reported drained closure')
    owned_ports = {MUX_LISTEN, MUX_PEER, CLIENT_MUX_LISTEN, CLIENT_MUX_PEER,
                   *(server_lane_port(i) for i in range(lanes)),
                   *(media_lane_port(i) for i in range(lanes)),
                   *(client_lane_port(i) for i in range(lanes))}
    supervisor.proc.terminate()
    h.until(lambda: supervisor.proc.poll() is not None, 40, 'integrated supervisor deadline')
    require(supervisor.proc.returncode == 0, 'integrated supervisor did not stop cleanly')
    for port in sorted(owned_ports):
        require(port_released(port), f'integrated topology left port {port} bound')
    require(state_empty(state_dir), 'integrated supervisor left owned temporary configuration')
    no_mux_processes()
    print(f'ok: {lanes} integrated client and server lanes — first-lane-only startup, per-lane deltas, '
          f'stop/repair of lane {lanes-1} with {lanes-1} peers live, no mux process at all, clean global stop')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('--integrated-client-lanes',type=int,choices=(30,40,60),
                        help='run only the integrated client/server capacity fixture')
    parser.add_argument('--integrated-client-paced',action='store_true',
                        help='use paced uplink in the selected capacity fixture')
    args = parser.parse_args()
    h = None
    previous = signal.signal(signal.SIGTERM, lambda n, f: (_ for _ in ()).throw(SystemExit(128 + n)))
    try:
        h = Harness(args.build_dir)
        if args.integrated_client_lanes:
            integrated_client_capacity(h,args.integrated_client_lanes,args.integrated_client_paced)
            print('PASS: integrated capacity exchange')
            return 0
        healthy_lane(h)
        sigint_stop(h)
        child_failure(h)
        partial_startup(h)
        partial_config_write(h)
        profile_rejection(h)
        two_lane_mapping(h)
        shared_two_lanes(h)
        shared_forty_lanes(h)
        integrated_usage_rejection(h)
        integrated_single_lane(h)
        integrated_forty_lanes(h)
        integrated_client_single_lane(h)
        integrated_client_paced(h)
        integrated_client_capacity(h)
        print('PASS: relay-first native supervisor exchange')
        return 0
    except Exception as error:
        print('FAIL:', str(error))
        if h:
            print('evidence:', h.path)
            for actor in h.actors:
                for line in actor.lines[-8:]:
                    print(actor.name + ':', line)
        return 1
    finally:
        if h:
            h.close()
        signal.signal(signal.SIGTERM, previous)


if __name__ == '__main__':
    raise SystemExit(main())
