#!/usr/bin/env python3
"""Actual CLI startup through owned HTTPS/coturn fixtures; no live VK/VPS."""
import argparse
import http.server
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import threading
import uuid

from run_local_test import Actor, Harness, LOOP, require, udp
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'vk_provision_probe'))
from run_https_test import certificates, Fixture

LINK_ID = 'fixture-009-sensitive-link'
ANON = 'fixture-sensitive-anonymous+/=&%'
SECRET = 'fixture-sensitive-preview+/=&%'
TOKEN = 'fixture-sensitive-call-token+/=&%'
SESSION = 'fixture-sensitive-session+/=&%'
PATHS = ['/method/auth.getAnonymToken', '/method/messages.getCallPreview',
         '/method/messages.getAnonymCallToken', '/fb.do', '/fb.do']
INVITE = 'https://calls.myteam.mail.ru/join/Fixture_Code-1'
WORKSPACE_PATHS = ['/api/v150/rapi/auth/guest', '/api/v150/wim/aim/startSession',
                   '/api/v150/rapi/okcalls/getAuthToken', '/fb.do', '/fb.do']
WS_GUEST_TOKEN = 'ws-fixture-guest-token'
WS_SN = 'ws-fixture-sn'
WS_AIMSID = 'ws-fixture-aimsid'
WS_CALL_TOKEN = 'ws-fixture-call-token'
WS_SESSION_KEY = 'ws-fixture-session-key'
WS_USER = 'fixture'  # must match the disposable coturn user database
WS_CAPS_TAIL = 'assertCaps=094613584C7F11D18222444553540000'


def workspace_post(self, index):
    """Real WorkSpace guest sequence: exact paths, hosts, content types,
    bodies, then credential mapping responses. Failure scenarios inject at
    the named stage without ever reflecting request secrets."""
    from urllib.parse import parse_qs
    server = self.server
    try:
        assert index < 5 and self.path == WORKSPACE_PATHS[index]
        assert self.headers['Host'] == ('u.myteam.vmailru.net' if index < 3 else 'calls.okcdn.ru')
        assert self.headers['User-Agent'] == 'WGTW/0.1'
        size = int(self.headers['Content-Length'])
        assert 0 < size <= 32768
        body = self.rfile.read(size).decode('ascii')
        if index in (0, 2):
            assert self.headers['Content-Type'] == 'application/json'
            payload = json.loads(body)
            assert isinstance(payload.get('reqId'), str) and len(payload['reqId']) == 36
            if index == 0:
                assert payload['params']['scopes'] == ['calls/Fixture_Code-1']
                assert isinstance(payload['params']['name'], str) and payload['params']['name']
            else:
                assert payload['aimsid'] == WS_AIMSID
        else:
            assert self.headers['Content-Type'] == 'application/x-www-form-urlencoded'
            values = parse_qs(body, keep_blank_values=True, strict_parsing=True)
            assert all(len(value) == 1 for value in values.values())
            fields = {key: value[0] for key, value in values.items()}
            if index == 1:
                server.device32 = fields['deviceId']
                assert fields['a'] == WS_GUEST_TOKEN and fields['userSn'] == WS_SN
                assert fields['ts'] == '1700000000' and len(fields['deviceId']) == 32
                assert fields['k'] == 'ic1zmlWFTdkiTnkL' and fields['clientName'] == 'webVKTeams'
                assert fields['sessionTimeout'] == '2592000'
                assert fields['assertCaps'].startswith('094613584C7F11D18222444553540000,')
            elif index == 3:
                session = json.loads(fields['session_data'])
                assert session['device_id'] == server.device32
                assert session == dict(auth_token=WS_CALL_TOKEN, device_id=server.device32,
                                       version=3, client_version=1.1, client_type='SDK_JS')
                assert fields['method'] == 'auth.anonymLogin' and fields['format'] == 'JSON'
                assert fields['application_key'] == 'CIAPPDKGDIHBABABA'
            else:
                assert fields['method'] == 'vchat.joinConversationByLink'
                assert fields['joinLink'] == 'Fixture_Code-1'
                assert fields['session_key'] == WS_SESSION_KEY and fields['anonymToken'] == WS_CALL_TOKEN
                assert fields['isVideo'] == 'false' and fields['protocolVersion'] == '6'
                assert fields['capabilities'] == '253F'
        server.observed.set()
        if index == 1:
            server.device32 = fields['deviceId']
        scenario, stage_index = server.scenario[len('workspace_'):], index
        replies = [
            dict(status=dict(code=20000), results=dict(token=WS_GUEST_TOKEN, sn=WS_SN, ts=1700000000,
                 apiServer='https://calls.okcdn.ru')),
            dict(response=dict(statusCode=200, data=dict(aimsid=WS_AIMSID))),
            dict(status=dict(code=20000), results=dict(token=WS_CALL_TOKEN,
                 apiServer='https://calls.okcdn.ru')),
            dict(error_code=0, session_key=WS_SESSION_KEY),
            dict(error_code=0, turn_server=dict(username=WS_USER, credential=server.password,
                 urls=[f'turn:203.0.113.42:{server.turn_port}?transport=udp'])),
        ]
        payload, status = json.dumps(replies[index]).encode(), 200
        if stage_index == 0 and scenario in ('rejected', 'cancel', 'malformed', 'oversized'):
            if scenario == 'rejected':
                payload = json.dumps(dict(status=dict(code=40100), results=dict())).encode()
            elif scenario == 'malformed':
                payload = b'{'
            elif scenario == 'oversized':
                payload = (b'{"padding":"' + b'x' * 70000 + b'"}')
            elif scenario in ('cancel', 'cancel_mid'):
                assert server.release.wait(5), 'cancellation fixture release timed out'
        elif stage_index == 2 and scenario == 'cancel_mid':
            assert server.release.wait(5)
        elif stage_index == 3 and scenario == 'cancel_join':
            assert server.release.wait(5)
        elif stage_index == 4 and scenario == 'unsupported_relay':
            replies[index]['turn_server']['urls'] = ['turn:relay.evil.example:3478?transport=udp',
                                                     'turns:203.0.113.42:5349?transport=tcp']
            payload = json.dumps(replies[index]).encode()
        self.send_response(status)
        self.send_header('Content-Length', str(len(payload)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(payload)
    except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
        pass
    except Exception as error:
        # Temporary diagnostics: assertion position only, never request data.
        import traceback
        summary = traceback.extract_tb(error.__traceback__)[-1]
        server.errors.append(f'workspace assert at line {summary.lineno}: {summary.line}')
        self.close_connection = True


def private_write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
    path.chmod(0o600)


class Handler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(3)

    def log_message(self, *_):
        pass

    def do_POST(self):
        from urllib.parse import parse_qs
        server = self.server
        with server.lock:
            index = server.requests
            server.requests += 1
        if self.path.startswith('/api/v150/') or (self.path == '/fb.do' and server.scenario.startswith('workspace')):
            workspace_post(self, index)
            return
        try:
            assert index < 5 and self.path == PATHS[index]
            assert self.headers['Host'] == ('api.vk.me' if index < 3 else 'calls.okcdn.ru')
            assert self.headers['User-Agent'] == 'WGTW/0.1'
            assert self.headers['Content-Type'] == 'application/x-www-form-urlencoded'
            size = int(self.headers['Content-Length'])
            assert 0 < size <= 32768
            values = parse_qs(self.rfile.read(size).decode('ascii'), keep_blank_values=True, strict_parsing=True)
            assert all(len(value) == 1 for value in values.values())
            fields = {key: value[0] for key, value in values.items()}
            if index < 3:
                device = fields['device_id']
                assert uuid.UUID(device).version == 4 and str(uuid.UUID(device)) == device
                if index == 0:
                    server.device = device
                assert device == server.device
                expected = dict(v='5.276', device_id=device, lang='en', link='https://vk.ru/call/join/' + LINK_ID)
                if index == 0:
                    expected.update(client_id='8093730', anonymName='WGTW')
                elif index == 1:
                    expected.update(anonymous_token=ANON, extended='1', fields='first_name,last_name,photo_200')
                else:
                    expected.update(anonymous_token=ANON, name='WGTW', user_id='-9007199254740993', secret=SECRET)
            else:
                expected = dict(format='JSON', application_key='CGMMEJLGDIHBABABA')
                if index == 3:
                    session = json.loads(fields['session_data'])
                    login_device = session['device_id']
                    assert uuid.UUID(login_device).version == 4 and login_device != server.device
                    assert session == dict(version=2, device_id=login_device, client_version='1.0.1')
                    expected.update(method='auth.anonymLogin', session_data=fields['session_data'])
                else:
                    expected.update(method='vchat.joinConversationByLink', joinLink=LINK_ID, isVideo='false',
                                    protocolVersion='5', anonymToken=TOKEN, session_key=SESSION)
            assert fields == expected
            server.observed.set()
            if index == 0 and server.scenario in ('exchange', 'stop', 'signal', 'eof', 'timeout'):
                assert server.release.wait(5)
            replies = [dict(response=dict(token=ANON)), dict(response=dict(user_id=-9007199254740993, secret=SECRET)),
                       dict(response=dict(token=TOKEN)), dict(session_key=SESSION),
                       dict(turn_server=dict(username='fixture', credential=server.password, urls=[
                           f'turn:203.0.113.42:{server.turn_port}?transport=udp']))]
            payload = json.dumps(replies[index]).encode()
            status = 200
            if index == 0 and server.scenario == 'captcha':
                payload = json.dumps(dict(error=dict(error_code=14, error_msg=SECRET, captcha_sid=SECRET))).encode()
            elif index == 1 and server.scenario == 'pool_flood':
                payload = json.dumps(dict(error=dict(error_code=9, error_msg=SECRET))).encode()
            elif index == 0 and server.scenario == 'malformed':
                payload = b'{'
            elif index == 0 and server.scenario == 'http':
                payload, status = SECRET.encode(), 403
            elif index == 4 and server.scenario == 'transport':
                replies[index]['turn_server']['urls'] = [f'turns:203.0.113.42:{server.turn_port}?transport=tcp']
                payload = json.dumps(replies[index]).encode()
            self.send_response(status)
            self.send_header('Content-Length', str(len(payload)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass
        except Exception:
            server.errors.append('sanitized fixture request assertion failed')
            self.close_connection = True


class Https:
    def __init__(self, h, scenario):
        directory = h.path / 'https'
        directory.mkdir(mode=0o700)
        self.ca = certificates(directory, False, scenario == 'tls')
        self.server = Fixture((LOOP, 0), Handler)
        self.server.scenario, self.server.requests, self.server.errors = scenario, 0, []
        self.server.lock = threading.Lock()
        self.server.observed, self.server.release = threading.Event(), threading.Event()
        self.server.password, self.server.turn_port = h.password, h.control_port
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(directory / 'server.pem', directory / 'server.key')
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()

    def close(self):
        self.server.release.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        require(not self.thread.is_alive(), 'HTTPS fixture failed to join')


def bootstrap_config(h, path, timeout=60000):
    values = h.config('client')
    for key in ('turn_host', 'turn_port', 'turn_username', 'turn_password'):
        del values[key]
    values.update(vk_call_link_file=str(path), vk_setup_timeout_ms=timeout)
    return values


def launch(h, https, values, label='client', keep_external=False):
    path = h.write_config(label, values)
    command = [str(h.build / 'wgtw_runtime_fixture'), 'client', '--config', str(path),
               '--fixture-port', str(https.server.server_port), '--fixture-ca', str(https.ca)]
    if keep_external:
        command += ['--keep-external-relay']
    return Actor(h, label, command)


def no_leaks(h, scenario=''):
    canaries = [LINK_ID, ANON, SECRET, TOKEN, SESSION, h.password]
    if scenario.startswith('workspace_'):
        canaries += [INVITE, WS_GUEST_TOKEN, WS_SN, WS_AIMSID, WS_CALL_TOKEN, WS_SESSION_KEY, WS_USER]
    for actor in h.actors:
        text = '\n'.join(actor.lines)
        for secret in canaries:
            require(secret not in text, 'runtime emitted a secret canary')


def no_relay_start(h, client, trap):
    require(not client.has('bootstrap_ready') and not client.has('relay_ready ') and not client.has('media_ready'),
            'failure/cancellation advanced the session')
    try:
        trap.recvfrom(2048)
    except BlockingIOError:
        pass
    else:
        raise RuntimeError('setup failure/cancellation sent traffic to TURN')
    h.no_delivery()


def config_cases(h, https, link):
    values = bootstrap_config(h, link)
    valid = ''.join(f'{key}={value}\n' for key, value in values.items())
    cases = [valid + f'{key}=fixture\n' for key in ('turn_host', 'turn_port', 'turn_username', 'turn_password')]
    cases += [valid + 'vk_call_link_file=duplicate\n', valid + 'fixture_ca=forbidden\n',
              valid.replace('vk_call_link_file=', 'unknown='), valid + 'vk_call_link=inline-secret-canary\n']
    for budget in ('0', '-1', '60001', '20junk'):
        cases.append(valid.replace('vk_setup_timeout_ms=60000', 'vk_setup_timeout_ms=' + budget))
    server = ''.join(f'{key}={value}\n' for key, value in h.config('server').items())
    cases.append(server + f'vk_call_link_file={link}\n')
    path = h.path / 'invalid.cfg'
    for index, text in enumerate(cases):
        private_write(path, text.encode())
        role = 'server' if index == len(cases)-1 else 'client'
        result = subprocess.run([str(h.build / 'wgtw_runtime'), role, '--config', str(path)],
                                capture_output=True, text=True, input='', timeout=3)
        require(result.returncode == 2 and result.stderr.startswith('config_error code='), 'bootstrap config was not rejected by actual parser')
        require('inline-secret-canary' not in result.stdout + result.stderr, 'config value exposed')
    # Production executable has no fixture/CA override arguments.
    private_write(path, valid.encode())
    result = subprocess.run([str(h.build / 'wgtw_runtime'), 'client', '--config', str(path), '--fixture-port', '1', '--fixture-ca', str(https.ca)],
                            capture_output=True, text=True, input='', timeout=3)
    require(result.returncode == 2 and 'bootstrap_started' not in result.stdout, 'production accepted fixture switches')
    path.chmod(0o644)
    result = subprocess.run([str(h.build / 'wgtw_runtime'), 'client', '--config', str(path)], capture_output=True, text=True, input='', timeout=3)
    require(result.returncode == 2, 'loose bootstrap config accepted')
    require(https.server.requests == 0, 'invalid config performed HTTPS')


def input_cases(h, https, trap):
    cases = [('missing', None, 'input_file'), ('empty', b'', 'input_file'), ('large', b'x'*2049, 'input_limit'),
             ('multiline', b'https://vk.ru/call/join/x\nextra\n', 'invalid_link'),
             ('nul', b'https://vk.ru/call/join/x\x00', 'invalid_link'),
             ('space', b' https://vk.ru/call/join/x\n', 'invalid_link'),
             ('host', b'https://evil.example/call/join/x\n', 'invalid_link'),
             ('loose', b'https://vk.ru/call/join/x\n', 'input_permission'),
             ('symlink', None, 'input_file'), ('fifo', None, 'input_file'), ('directory', None, 'input_file')]
    for name, data, category in cases:
        path = h.path / ('link-' + name)
        if data is not None:
            private_write(path, data)
        if name == 'loose': path.chmod(0o644)
        if name == 'symlink': path.symlink_to(h.path / 'link-loose')
        if name == 'fifo': os.mkfifo(path, 0o600)
        if name == 'directory': path.mkdir(mode=0o700)
        actor = launch(h, https, bootstrap_config(h, path), 'input-' + name)
        h.wait_line(actor, 'bootstrap_failed category=' + category + ' ')
        h.finish(actor, failed=True)
        require(actor.has('bootstrap_closed joined=1'), 'input rejection did not join worker')
        no_relay_start(h, actor, trap)
    # The config reader itself must also reject a FIFO before any blocking read.
    fifo = h.path / 'config-fifo'
    os.mkfifo(fifo, 0o600)
    result = subprocess.run([str(h.build / 'wgtw_runtime'), 'client', '--config', str(fifo)], capture_output=True, text=True, input='', timeout=3)
    require(result.returncode == 2 and result.stderr.startswith('config_error code='), 'FIFO config blocked or bypassed parser')
    require(https.server.requests == 0, 'invalid protected input performed HTTPS')


def workspace_scenarios(h, https, scenario, trap):
    """WorkSpace guest invite through the same bootstrap path: dispatch by
    validated invite type, the exact five-request exchange, staged failures,
    and cancellation. Fixture credentials only; no live provider."""
    link = h.path / 'workspace-invite'
    private_write(link, (INVITE + '\r\n').encode())
    if scenario == 'workspace_invalid_invite':
        for shape in ('https://calls.myteam.mail.ru/join/\n',
                      'http://calls.myteam.mail.ru/join/Fixture_Code-1\n',
                      'https://evil.example/join/Fixture_Code-1\n',
                      'https://calls.myteam.mail.ru/join/bad code\n'):
            private_write(link, shape.encode())
            actor = launch(h, https, bootstrap_config(h, link), 'workspace-invalid')
            h.wait_line(actor, 'bootstrap_failed category=invalid_link ')
            h.finish(actor, failed=True)
            require(actor.has('bootstrap_closed joined=1'), 'invalid invite did not join worker')
            no_relay_start(h, actor, trap)
            require(https.server.requests == 0, 'invalid invite performed HTTPS')
        return
    client = launch(h, https, bootstrap_config(h, link))
    h.wait_line(client, 'bootstrap_started')
    if scenario == 'workspace_cancel':
        h.until(https.server.observed.is_set, 3, 'no pending workspace request')
        client.send('stop')
        h.finish(client)
        require(client.has('bootstrap_closed joined=1'), 'workspace cancellation did not join worker')
        require(not client.has('bootstrap_failed '), 'user cancellation became a failure')
        no_relay_start(h, client, trap)
        require(https.server.requests == 1, 'cancellation ran later workspace steps')
        return
    if scenario == 'workspace_cancel_mid':
        h.until(lambda: https.server.requests == 3, 5, 'exchange did not reach the grant stage')
        client.send('stop')
        h.finish(client)
        require(client.has('bootstrap_closed joined=1'), 'mid-sequence cancellation did not join worker')
        no_relay_start(h, client, trap)
        require(https.server.requests == 3, 'cancellation ran later workspace steps')
        return
    if scenario == 'workspace_exchange':
        https.server.release.set()
        h.wait_line(client, 'bootstrap_ready')
        _, ip, port = h.wait_line(client, 'relay_ready ').split()
        values = h.config('server')
        values.update(expected_relay_address=ip, expected_relay_port=int(port))
        server = h.launch('server', h.write_config('server', values))
        h.wait_line(server, 'listening')
        client.send('start')
        h.wait_line(client, 'media_ready')
        h.wait_line(server, 'media_ready')
        h.exchange()
        h.stop_pair(client, server)
        require(client.has('bootstrap_closed joined=1') and https.server.requests == 5,
                'workspace exchange/join evidence missing')
        return
    expected = {
        'workspace_rejected': 'provision stage=workspace_guest_token reason=provider_rejected code=40100',
        'workspace_malformed': 'provision stage=workspace_guest_token reason=malformed_response code=0',
        'workspace_oversized': 'provision stage=workspace_guest_token reason=response_limit code=0',
        'workspace_unsupported_relay': 'provision stage=workspace_call_join reason=invalid_relay code=0',
    }[scenario]
    h.wait_line(client, 'bootstrap_failed category=' + expected)
    h.finish(client, failed=True)
    require(client.has('bootstrap_closed joined=1'), 'failed workspace setup did not join worker')
    no_relay_start(h, client, trap)
    require(https.server.requests == (5 if scenario == 'workspace_unsupported_relay' else 1),
            'failed workspace setup continued/omitted HTTPS')


def run(h, https, scenario, trap):
    if scenario.startswith('workspace_'):
        workspace_scenarios(h, https, scenario, trap)
        return
    link = h.path / 'private-call-link'
    private_write(link, ('https://vk.ru/call/join/' + LINK_ID + '\r\n').encode())
    if scenario == 'config':
        config_cases(h, https, link)
        return
    if scenario == 'input_files':
        input_cases(h, https, trap)
        return
    if scenario in ('pool_warm', 'pool_flood', 'pool_quota', 'pool_seats'):
        pool = h.path / 'credential-pool'
        pool.mkdir(mode=0o700)
        values = bootstrap_config(h, link)
        values.update(credential_pool_dir=str(pool), credential_pool_slot=0)
        if scenario == 'pool_flood':
            for label, category in (('first-flood', 'provision stage=preview'),
                                    ('cached-flood', 'credential_cooldown')):
                client = launch(h, https, values, label)
                h.wait_line(client, 'bootstrap_failed category=' + category)
                h.finish(client, failed=True)
                no_relay_start(h, client, trap)
                require(https.server.requests == 2, 'flood cooldown sent another HTTPS request')
            return

        if scenario == 'pool_seats':
            # seat_limit=4 per endpoint key and the fixture credential exposes
            # exactly one endpoint, so four concurrent workers hold every seat
            # and the fifth exhausts the pool locally. The record must say so:
            # no fabricated provider rejection, no 429. Confirmed deallocations
            # must hand every seat back to the ledger as released.
            ports = [udp() for _ in range(5)]
            try:
                bind_ports = [sock.getsockname()[1] for sock in ports]
            finally:
                for sock in ports:
                    sock.close()
            holders = []
            # Staggered launches: four simultaneous Allocate requests to one
            # coturn can time a response out (reTurn ResponseTimeout 8008),
            # which would fail a holder instead of holding its seat. Each
            # holder keeps its seat while the next launches.
            for index, port in enumerate(bind_ports[:4]):
                client = launch(h, https, dict(values, local_bind_port=port),
                                f'pool-seats-{index}')
                h.wait_line(client, 'relay_ready ', 20)
                holders.append(client)
            exhausted = launch(h, https, dict(values, local_bind_port=bind_ports[4]),
                               'pool-seats-fifth')
            h.wait_line(exhausted,
                        'bootstrap_failed category=seat_unavailable stage=complete reason=none code=0')
            h.finish(exhausted, failed=True)
            for client in holders:
                client.send('stop')
                h.finish(client)
            states = [line.split()[4] for line in (pool / 'seats').read_text().splitlines()]
            require(states and all(state == 'released' for state in states),
                    'confirmed deallocations did not release every seat')
            return

        ports = [udp(), udp()]
        try:
            bind_ports = [sock.getsockname()[1] for sock in ports]
        finally:
            for sock in ports:
                sock.close()
        if scenario == 'pool_quota':
            first = launch(h, https, dict(values, local_bind_port=bind_ports[0]), 'pool-quota-first')
            h.wait_line(first, 'relay_ready ')
            rejected = launch(h, https, dict(values, local_bind_port=bind_ports[1]), 'pool-quota-second')
            h.wait_line(rejected, 'failed category=turn_allocation code=486')
            h.finish(rejected, failed=True)
            parked = launch(h, https, values, 'pool-quota-parked')
            h.wait_line(parked, 'bootstrap_failed category=credential_cooldown ')
            h.finish(parked, failed=True)
            require(https.server.requests == 5 and not parked.has('relay_ready '),
                    'quota cooldown attempted another mint or allocation')
            first.send('stop')
            h.finish(first)
            return

        pair = [launch(h, https, dict(values, local_bind_port=port), f'pool-{index}')
                for index, port in enumerate(bind_ports)]
        relays = [h.wait_line(client, 'relay_ready ') for client in pair]
        require(len(set(relays)) == 2, 'shared credential did not yield distinct allocations')
        require(sum(client.has('credential_pool hit') for client in pair) == 1,
                'exactly one worker should reuse the concurrently minted credential')
        for client in pair:
            client.send('stop')
            h.finish(client)
        warm = launch(h, https, values, 'pool-reconnect')
        h.wait_line(warm, 'relay_ready ')
        require(warm.has('credential_pool hit') and https.server.requests == 5,
                'warm reconnect did not skip VK HTTPS')
        warm.send('stop')
        h.finish(warm)
        return
    client = launch(h, https, bootstrap_config(h, link, 300 if scenario == 'timeout' else 60000), keep_external=scenario == 'external')
    h.wait_line(client, 'bootstrap_started')
    if scenario in ('exchange', 'stop', 'signal', 'eof', 'timeout'):
        h.until(https.server.observed.is_set, 3, 'no actual pending HTTPS request')
        client.send('status')
        h.wait_line(client, 'status state=provisioning')
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.bind((LOOP, h.client_port))
        finally:
            probe.close()
        h.client_peer.sendto(b'before-setup', (LOOP, h.client_port))
        h.no_delivery()
    if scenario == 'exchange':
        https.server.release.set()
        h.wait_line(client, 'bootstrap_ready')
        _, ip, port = h.wait_line(client, 'relay_ready ').split()
        values = h.config('server')
        values.update(expected_relay_address=ip, expected_relay_port=int(port))
        server = h.launch('server', h.write_config('server', values))
        h.wait_line(server, 'listening')
        h.client_peer.sendto(b'before-media', (LOOP, h.client_port))
        h.status(client, lambda stats: int(stats['pre_ready']) >= 1)
        h.no_delivery()
        client.send('start')
        h.wait_line(client, 'media_ready')
        h.wait_line(server, 'media_ready')
        h.exchange()
        h.stop_pair(client, server)
        require(client.has('bootstrap_closed joined=1') and https.server.requests == 5, 'setup exchange/join evidence missing')
        return
    if scenario in ('stop', 'signal', 'eof'):
        if scenario == 'stop': client.send('stop')
        elif scenario == 'signal':
            client.proc.send_signal(signal.SIGTERM)
            client.proc.send_signal(signal.SIGTERM)
        else: client.proc.stdin.close()
        h.finish(client)
        require(client.has('bootstrap_closed joined=1'), 'pending HTTP cancellation did not join worker')
        require(not client.has('bootstrap_failed '), 'user cancellation became a failure')
        no_relay_start(h, client, trap)
        require(https.server.requests == 1, 'cancellation ran later provisioning steps')
        return
    expected = {
        'captcha': 'provision stage=anonymous_token reason=captcha_required code=14',
        'malformed': 'provision stage=anonymous_token reason=malformed_response code=0',
        'http': 'provision stage=anonymous_token reason=http code=403',
        'tls': 'provision stage=anonymous_token reason=tls code=0',
        'transport': 'unsupported_transport stage=complete reason=none code=0',
        'external': 'external_relay_not_enabled stage=complete reason=none code=0',
        'timeout': 'provision stage=anonymous_token reason=timeout code=0',
    }[scenario]
    h.wait_line(client, 'bootstrap_failed category=' + expected)
    h.finish(client, failed=True)
    require(client.has('bootstrap_closed joined=1'), 'failed setup did not join worker')
    no_relay_start(h, client, trap)
    expected_requests = 0 if scenario == 'tls' else 5 if scenario in ('external', 'transport') else 1
    require(https.server.requests == expected_requests, 'failed setup continued/omitted HTTPS')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('--test', required=True)
    args = parser.parse_args()
    h = https = None
    previous = signal.signal(signal.SIGTERM, lambda number, frame: (_ for _ in ()).throw(SystemExit(128+number)))
    try:
        h = Harness(args.build_dir)
        trap = None
        if args.test in ('exchange', 'pool_warm', 'pool_quota', 'pool_seats', 'workspace_exchange'):
            h.start_turn(user_quota=1 if args.test == 'pool_quota' else None)
        else:
            trap = udp()
            h.sockets.append(trap)
            h.control_port = trap.getsockname()[1]
        https = Https(h, args.test)
        run(h, https, args.test, trap)
        no_leaks(h, args.test)
        require(not https.server.errors, 'HTTPS request assertions failed')
        print('PASS: bootstrap ' + args.test)
        return 0
    except Exception as error:
        print('FAIL:', str(error))
        if https:
            for item in https.server.errors[:4]:
                print('fixture:', item)
        if h: print('evidence:', h.path)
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
