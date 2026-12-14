#!/usr/bin/env python3
"""Provision and run an integrated shared client lane over loopback fixtures."""
import argparse
from pathlib import Path

import signal
from run_bootstrap_test import Https, INVITE, bootstrap_config, no_leaks, private_write
from run_local_test import Actor, Harness, free_port, require


def workspace_shared(h, https, reject_server_pin, pool, warm=False):
    invite = h.path / 'workspace-invite'
    private_write(invite, (INVITE + '\r\n').encode())
    values = bootstrap_config(h, invite)
    lane_port = free_port()
    while lane_port in (h.client_port, h.media_port, values['wg_peer_port']):
        lane_port = free_port()
    values.update(relay_first='on', local_bind_port=lane_port,
                  credential_pool_dir=str(pool), credential_pool_slot=0)
    if reject_server_pin:
        values['peer_fingerprint'] = h.fp['wrong']
    config = h.write_config('shared-client', values)
    server_values = dict(h.config('server'), relay_first='on')
    for key in ('expected_relay_address', 'expected_relay_port'):
        server_values.pop(key, None)
    server = h.launch('server', h.write_config('server-relay-first', server_values))
    h.wait_line(server, 'listening')
    shared = Actor(h, 'shared-client', [
        str(h.build / 'wgtw_shared_runtime_fixture'), 'client',
        '--fixture-port', str(https.server.server_port), '--fixture-ca', str(https.ca),
        '--config', str(config), '--integrated', f"{h.client_port}:{values['wg_peer_port']}",
    ])
    h.wait_line(shared, 'lane_bootstrap_started index=0')
    h.wait_line(shared, 'lane_bootstrap_ready index=0', 20)
    h.wait_line(shared, f'lane_credential_pool index=0 {"hit" if warm else "mint"}', 20)
    require(https.server.requests == 5, 'credential reuse should keep the total at five HTTPS requests')
    h.wait_line(shared, 'lane_relay_ready index=0 ', 20)
    if reject_server_pin:
        h.wait_line(shared, 'lane_failed index=0 category=media_identity ', 20)
        require(not shared.has('lane_media_ready index=0'), 'a mismatched pin admitted media')
    else:
        h.wait_line(shared, 'lane_media_ready index=0', 20)
        h.wait_line(server, 'media_ready', 20)
        shared.send('mux_up 0')
        shared.send('mux_status')
        h.wait_line(shared, f'mux_status {{"active":[{lane_port}],')
        h.exchange()
    shared.send('stop')
    h.wait_line(shared, 'lane_closed index=0 drained=1', 30)
    h.until(lambda: shared.proc.poll() is not None, 30, 'shared client shutdown deadline')
    require(shared.proc.returncode == 0, 'shared client did not stop cleanly')
    require(shared.has('lane_bootstrap_closed index=0 joined=1') and
            shared.has('lane_closed index=0 drained=1'),
            'shared client did not drain its owned lane work')
    states = [line.split()[4] for line in (pool / 'seats').read_text().splitlines()]
    require(states and all(state == 'released' for state in states),
            'closed TURN allocation did not return its credential seat')
    server.send('stop')
    h.finish(server)
    if reject_server_pin:
        print('ok: a WorkSpace lane with a rejected pin drained and joined')
    else:
        print('ok: the integrated shared client provisioned its WorkSpace lane and '
              'forwarded exact traffic through coturn and the relay-first server')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('--reject-server-pin', action='store_true')
    args = parser.parse_args()
    h = https = None
    previous = signal.signal(signal.SIGTERM, lambda n, f: (_ for _ in ()).throw(SystemExit(128 + n)))
    try:
        h = Harness(Path(args.build_dir).resolve())
        h.start_turn()
        https = Https(h, 'workspace_shared')
        pool = h.path / 'credential-pool'
        pool.mkdir(mode=0o700)
        workspace_shared(h, https, args.reject_server_pin, pool)
        if not args.reject_server_pin:
            workspace_shared(h, https, False, pool, warm=True)
        no_leaks(h, 'workspace_shared')
        require(not https.server.errors, 'HTTPS request assertions failed')
        print('PASS: workspace shared-runtime lane')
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
        try:
            if h:
                h.close()
        finally:
            try:
                if https:
                    https.close()
            finally:
                signal.signal(signal.SIGTERM, previous)


if __name__ == '__main__':
    raise SystemExit(main())
