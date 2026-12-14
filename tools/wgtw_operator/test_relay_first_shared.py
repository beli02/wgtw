#!/usr/bin/env python3
"""Shared-runtime regression with real binaries over owned loopback fixtures.

Exercises the complete shared-server chain: the built wgtw_shared_runtime,
this repository's relay_first_server.py supervisor and the built
wgtw_parallel_mux, plus a stock per-process wgtw_runtime client through a
disposable coturn fixture. A second phase replaces the per-process client
with a real wgtw_shared_runtime client lane: unified readiness/status
records, route-gated TURN dialing against the fixture's explicit
route-ready acknowledgment (no OS route changes), authenticated media
activating the server mux lane, exact payloads both directions and clean
drain of both shared processes. No SSH, VPS, VK, routes or candidate
launcher.
"""
import argparse
import signal
import socket
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'wgtw_runtime'))
from run_local_test import Actor, Harness, LOOP, require  # noqa: E402

SUPERVISOR = HERE / 'relay_first_server.py'
MUX_LISTEN, MUX_PEER, LANE0_PORT, MEDIA0_PORT = 39211, 39212, 39213, 56671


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


def base_config(h):
    return {'cert_pem_path': str(h.path / 'server_cert.pem'),
            'key_pem_path': str(h.path / 'server_key.pem'),
            'peer_fingerprint': h.fp['client'],
            'server_media_bind_address': LOOP}


def supervisor_command(h):
    return [sys.executable, str(SUPERVISOR), '--config', str(h.path / 'server-base.cfg'),
            '--runtime', str(h.build / 'wgtw_shared_runtime'),
            '--mux', str(h.build / 'wgtw_parallel_mux'),
            '--lanes', '1', '--shared-engine']


def wait_new_line(h, actor, prefix, after, timeout):
    """Require a record emitted strictly after line index `after`.

    wait_line matches any earlier line too; re-listen assertions must observe
    a genuinely new event rather than the initial startup record.
    """
    h.until(lambda: any(line.startswith(prefix) for line in actor.lines[after:]), timeout,
            actor.name + ' did not report a new ' + prefix)
    return next(line for line in actor.lines[after:] if line.startswith(prefix))


def stop_supervisor(h, supervisor):
    supervisor.proc.terminate()
    h.until(lambda: supervisor.proc.poll() is not None, 30, 'supervisor shutdown deadline')
    require(supervisor.proc.returncode == 0, 'supervisor did not stop cleanly')
    for port in (MUX_LISTEN, LANE0_PORT, MEDIA0_PORT):
        require(port_released(port), f'supervisor left port {port} bound')


def healthy_lane(h):
    control = h.start_turn()
    h.write_config('server-base', base_config(h))
    supervisor = Actor(h, 'supervisor', supervisor_command(h))
    # Real shared-server records must reach the supervisor: the listener
    # readiness line only appears after decoding lane_listening index=0.
    h.wait_line(supervisor, 'listener_ready index=0', 15)
    cc = h.config('client', control)
    cc.update(server_media_port=MEDIA0_PORT, relay_first='on')
    client = h.launch('client', h.write_config('client', cc))
    h.wait_line(client, 'media_ready', 20)
    # media_ready must activate exactly lane 0's mux port.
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
    # Mark the record position after the exchange: a later listener_ready must
    # be a new decoded re-listen event, never the startup record.
    relisten_mark = len(supervisor.lines)
    client.send('stop')
    h.finish(client)
    # A closed client returns the lane to a NEW decoded listening record and
    # the supervisor deactivates the mux lane again.
    wait_new_line(h, supervisor, 'listener_ready index=0', relisten_mark, 30)
    stop_supervisor(h, supervisor)
    print('ok: shared server listener readiness, authenticated media, lane activation, exact payloads, re-listen, drained stop')


def shared_client_lane(h):
    front = h.start_turn(proxy=True)
    h.write_config('server-base', base_config(h))
    supervisor = Actor(h, 'supervisor', supervisor_command(h))
    h.wait_line(supervisor, 'listener_ready index=0', 15)
    # Route gating needs the external profile; the proxied coturn front port
    # lets the fixture observe whether the shared client dials TURN at all.
    cc = h.config('client', front)
    cc.update(server_media_port=MEDIA0_PORT, relay_first='on',
              network_mode='external', route_handshake='on')
    shared = Actor(h, 'shared-client',
                   [str(h.build / 'wgtw_shared_runtime'), 'client',
                    '--config', str(h.write_config('client-shared', cc))])
    # Readiness record first: the gated lane announces its TURN control target
    # through the unified contract before any dialing may happen.
    h.wait_line(shared, 'lane_turn_control index=0 ' + LOOP, 10)
    dials_before = h.turn_dials
    deadline = time.monotonic() + 0.8
    while time.monotonic() < deadline:
        h.pump(0.05)
    require(h.turn_dials == dials_before,
            'shared client dialed TURN before the route-ready acknowledgment')
    require(not shared.has('lane_relay_ready index=0'),
            'shared client allocated TURN before the route-ready acknowledgment')
    # The fixture's explicit acknowledgment releases TURN dialing; no OS route
    # was touched by either side.
    shared.send('route_ready 0')
    ready = h.wait_line(shared, 'lane_relay_ready index=0 ', 20)
    require(h.turn_dials > dials_before, 'shared client did not dial TURN after acknowledgment')
    _, _, relay_ip, relay_port = ready.split()
    require((relay_ip, 49152 <= int(relay_port) <= 49279) == (LOOP, True),
            'relay_ready record did not carry the fixture relayed endpoint')
    # The relay-first lane auto-starts media at relay_ready; a redundant start
    # must record the rejection per lane without killing the shared process.
    shared.send('start 0')
    h.wait_line(shared, 'lane_command_rejected index=0', 10)
    require(shared.proc.poll() is None, 'rejected lane command killed the shared client')
    h.wait_line(shared, 'lane_media_ready index=0', 20)
    # Status must round-trip the unified per-lane record with full counters.
    shared.send('status')
    status = h.wait_line(shared, 'lane_status index=0 state=running ', 10)
    require(len(status) > 256, 'full shared client status counters were truncated or dropped')
    # Authenticated client media readiness activates exactly lane 0.
    h.wait_line(supervisor, 'lane_admitted index=0 active=1', 10)
    server_wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        server_wire.bind((LOOP, MUX_PEER))
        server_wire.setblocking(False)
        exchange(h, server_wire)
    finally:
        server_wire.close()
    relisten_mark = len(supervisor.lines)
    shared.send('stop')
    h.until(lambda: shared.proc.poll() is not None, 30, 'shared client shutdown deadline')
    require(shared.proc.returncode == 0, 'shared client did not stop cleanly')
    require(shared.has('lane_bootstrap_closed index=0 joined=1') and
            shared.has('lane_closed index=0 drained=1'),
            'shared client did not drain its owned lane work')
    require(port_released(h.client_port), 'shared client left its local port bound')
    wait_new_line(h, supervisor, 'listener_ready index=0', relisten_mark, 30)
    stop_supervisor(h, supervisor)
    print('ok: shared client records, route-gated TURN dialing, authenticated lane activation, exact payloads, re-listen, drained stop')


def shared_shutdown_guard(h):
    front = h.start_turn(proxy=True)
    cc = h.config('client', front)
    cc.update(server_media_port=MEDIA0_PORT, relay_first='on',
              network_mode='external', route_handshake='on')
    # First lane: ordinary repair must keep working after the shutdown guard.
    shared = Actor(h, 'shared-guard',
                   [str(h.build / 'wgtw_shared_runtime'), 'client',
                    '--config', str(h.write_config('client-guard', cc))])
    h.wait_line(shared, 'lane_turn_control index=0 ' + LOOP, 10)
    shared.send('repair 0')
    mark = len(shared.lines)
    wait_new_line(h, shared, 'lane_turn_control index=0', mark, 10)
    dials = h.turn_dials
    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline:
        h.pump(0.05)
    require(h.turn_dials == dials, 'repaired lane dialed TURN before acknowledgment')
    shared.send('route_ready 0')
    h.wait_line(shared, 'lane_relay_ready index=0 ', 20)
    # Pending repair callbacks must not resurrect a lane after global stop:
    # the running controller leaves a 10 ms repair timer armed, then one write
    # delivers stop plus a buffered route_ready that must both be inert.
    shared.send('repair 0')
    stop_mark = len(shared.lines)
    shared.proc.stdin.write(b'stop\nroute_ready 0\n')
    shared.proc.stdin.flush()
    h.until(lambda: shared.proc.poll() is not None, 30, 'shared guard shutdown deadline')
    require(shared.proc.returncode == 0, 'shared guard client did not stop cleanly')
    require(shared.has('lane_closed index=0 drained=1'),
            'pending-repair stop did not drain its owned lane work')
    # A stopped controller may still emit its own TURN shutdown traffic; what
    # global stop must prevent is a new allocation, so no fresh relay_ready.
    require(not any(line.startswith('lane_relay_ready') for line in shared.lines[stop_mark:]),
            'pending repair or buffered route_ready restarted a stopped lane')
    require(port_released(h.client_port), 'shared guard client left its local port bound')
    # The original defect shape: stop and route_ready batched in one write
    # before any controller exists must exit instead of dialing TURN.
    second = Actor(h, 'shared-batched',
                   [str(h.build / 'wgtw_shared_runtime'), 'client',
                    '--config', str(h.write_config('client-batched', cc))])
    h.wait_line(second, 'lane_turn_control index=0 ' + LOOP, 10)
    dials = h.turn_dials
    second.proc.stdin.write(b'stop\nroute_ready 0\n')
    second.proc.stdin.flush()
    h.until(lambda: second.proc.poll() is not None, 30, 'batched-stop shutdown deadline')
    require(second.proc.returncode == 0, 'batched stop did not exit cleanly')
    require(second.has('lane_closed index=0 drained=1'),
            'batched stop did not report drained closure')
    require(h.turn_dials == dials and not second.has('lane_relay_ready index=0'),
            'buffered route_ready after stop initiated TURN work')
    print('ok: shutdown outranks buffered commands and pending repair callbacks; ordinary repair retained')


def status_record(h):
    # The operator polls shared lanes with per-lane status commands; the full
    # counter record must round-trip the contract and bounded line budgets.
    cfg = base_config(h)
    cfg.update(relay_first='on', local_bind_port=LANE0_PORT, wg_peer_port=MUX_LISTEN,
               server_media_bind_port=MEDIA0_PORT)
    direct = Actor(h, 'shared-status',
                   [str(h.build / 'wgtw_shared_runtime'), 'server',
                    '--config', str(h.write_config('server-status', cfg))])
    h.wait_line(direct, 'lane_listening index=0', 10)
    direct.send('status')
    h.wait_line(direct, 'lane_status index=0 state=turn_ready ', 10)
    require(any(len(line) > 256 for line in direct.lines if line.startswith('lane_status ')),
            'full shared status counters were truncated or dropped')
    direct.send('stop')
    h.until(lambda: direct.proc.poll() is not None, 20, 'shared runtime status-run drain deadline')
    require(direct.proc.returncode == 0 and direct.has('lane_closed index=0 drained=1'),
            'shared runtime did not drain after status polling')
    print('ok: shared status records round-trip full counter lines with clean drain')


def failure_record(h):
    holder = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        holder.bind((LOOP, MEDIA0_PORT))
        # The real producer: a complete lane configuration whose media port is
        # already owned must surface as a contract failure record, not silence.
        failed = base_config(h)
        failed.update(relay_first='on', local_bind_port=LANE0_PORT, wg_peer_port=MUX_LISTEN,
                      server_media_bind_port=MEDIA0_PORT)
        direct = Actor(h, 'shared-direct',
                       [str(h.build / 'wgtw_shared_runtime'), 'server',
                        '--config', str(h.write_config('server-failed', failed))])
        h.wait_line(direct, 'lane_failed index=0 category=local_port_bind ', 10)
        direct.send('stop')
        h.until(lambda: direct.proc.poll() is not None, 20, 'shared runtime failure-run drain deadline')
        require(direct.proc.returncode == 0, 'shared runtime did not drain after lane failure')
        # The real consumer: the supervisor recognizes the failed record,
        # stops and drains its owned children instead of carrying traffic.
        h.write_config('server-base', base_config(h))
        supervisor = Actor(h, 'supervisor-failed', supervisor_command(h))
        h.wait_line(supervisor, 'relay_first_listeners_started', 10)
        h.until(lambda: supervisor.proc.poll() is not None, 20, 'supervisor failure deadline')
        require(supervisor.proc.returncode != 0 and supervisor.has('relay_first_server_failed'),
                'supervisor did not report the shared lane failure')
        require(port_released(MUX_LISTEN), 'failed supervisor left the mux port bound')
    finally:
        holder.close()
    print('ok: real shared lane failure record emitted, recognized and drained')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-dir', required=True)
    args = parser.parse_args()
    h = None
    previous = signal.signal(signal.SIGTERM, lambda n, f: (_ for _ in ()).throw(SystemExit(128 + n)))
    try:
        h = Harness(args.build_dir)
        healthy_lane(h)
        shared_client_lane(h)
        shared_shutdown_guard(h)
        status_record(h)
        failure_record(h)
        print('PASS: relay-first shared runtime exchange')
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
