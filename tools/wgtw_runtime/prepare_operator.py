#!/usr/bin/env python3
"""Offline manual-test bundle creation. Reads local inputs, never connects to VK or SSH."""
import argparse
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[2]
DEPS = [('build/002-deps/resiprocate-src', '370265880cf96cb67361aca3a9cddaf64c084720'),
        ('build/004-deps/libsrtp-src', '24b3bf8f19b6f5ab4cd2bcceb4f4064efca86fd5'),
        ('build/_deps/asio-src', None)]


def private_write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(data if isinstance(data, bytes) else data.encode())


def command(args):
    return subprocess.run(args, check=True, capture_output=True, timeout=30).stdout


def read_input(path, cap):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError('protected operator input required')
        data = stream.read(cap+1)
        if not data or len(data) > cap:
            raise ValueError('operator input bounds')
        return data.decode()


def bundle_sources(output):
    pins = {}
    with output.open('xb') as stream, tarfile.open(fileobj=stream, mode='w:gz') as archive:
        def clean(info):
            info.uid = info.gid = 0
            info.uname = info.gname = ''
            if info.issym():
                target = Path(info.linkname)
                if target.is_absolute() or '..' in target.parts:
                    raise ValueError('unexpected source symlink')
            return info

        def add(path, name):
            archive.add(path, arcname='wgtw/' + name, recursive=False, filter=clean)

        for name in ['README.md', 'docs/architecture.md', 'docs/benchmarks.md']:
            add(ROOT/name, name)
        for directory in ['src', 'tools/wgtw_runtime', 'tools/local_media_turn_probe',
                          'tools/media_session_probe', 'tools/return_build_probe', 'tools/vk_provision_probe']:
            for path in sorted((ROOT/directory).rglob('*')):
                relative = path.relative_to(ROOT)
                if any(part in ('build', 'build_asan', '__pycache__') for part in relative.parts):
                    continue
                if path.is_file() and path.suffix in ('.cpp', '.hpp', '.py', '.txt', '.patch', '.md'):
                    add(path, relative.as_posix())
        for directory, expected in DEPS:
            dep = ROOT/directory
            head = command(['git', '-C', str(dep), 'rev-parse', 'HEAD']).decode().strip()
            if expected and head != expected:
                raise ValueError('dependency pin mismatch')
            pins[directory] = head
            gitdir = Path(command(['git', '-C', str(dep), 'rev-parse', '--absolute-git-dir']).decode().strip())
            if (gitdir/'objects/info/alternates').exists():
                raise ValueError('dependency objects are not standalone')
            # Tracked public dependency files/notices only. No cached build outputs.
            paths = command(['git', '-C', str(dep), 'ls-files', '-z']).decode().split('\0')
            for name in paths:
                if name and (dep/name).is_file():
                    add(dep/name, directory + '/' + name)
            # Preserve revision/diff verification without copying remotes,
            # credentials, hooks, reflogs or machine-specific Git configuration.
            for name in ['HEAD', 'index', 'packed-refs', 'shallow']:
                if (gitdir/name).is_file():
                    add(gitdir/name, directory + '/.git/' + name)
            for name in ['objects', 'refs']:
                # Detached shallow checkouts can have no refs at all. Git still
                # requires the directory to recognize this as a repository.
                add(gitdir/name, directory + '/.git/' + name)
                for path in sorted((gitdir/name).rglob('*')):
                    if path.is_file():
                        add(path, directory + '/.git/' + path.relative_to(gitdir).as_posix())
            config = b'[core]\nrepositoryformatversion = 0\nbare = false\nfilemode = true\n'
            info = tarfile.TarInfo('wgtw/' + directory + '/.git/config')
            info.size, info.mode = len(config), 0o600
            archive.addfile(info, io.BytesIO(config))
    output.chmod(0o600)
    return pins


BUILD_SCRIPT = '''#!/bin/sh
set -eu
umask 077
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$here"
# Build inside this new test directory only. No packages/services/network config.
cmake --version
c++ --version
openssl version
if [ ! -d wgtw ]; then tar -xzf source.tar.gz; fi
cmake -S wgtw/tools/wgtw_runtime -B wgtw/build/operator -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DASIO_INCLUDE_DIR="$here/wgtw/build/_deps/asio-src/include"
cmake --build wgtw/build/operator --parallel 2 --target wgtw_runtime
cp wgtw/build/operator/wgtw_runtime server/wgtw_runtime
echo "Server binary prepared in server/. Existing services were not changed."
'''

GUIDE = '''# Manual transport test

The preparation command creates these files OFFLINE. It does not contact VK
or the VPS, or change your VPN/routes. You control the connection step.
Keep this directory private: it contains transport private keys and a call link.
The source.tar.gz archive contains source/public dependencies only, not these inputs.

## 1. Prepare the VPS while your current connection is available

Use your usual SSH client in a separate terminal.
Keep SSH host-key verification enabled. Use the operator's normal interactive
authentication; no script here enters a password or alters SSH settings.

Copy source.tar.gz, source.sha256, build-server.sh and the server/ folder to a NEW
private test directory on the VPS using your normal SSH/SCP tooling. The server
folder contains only its own transport key, its certificate, a public peer pin,
a config template and the synthetic probe helper. Do not copy the client key or
call-link file to the VPS. Do not replace existing VPN services/configuration.

On the VPS, in the new test directory, verify the archive checksum and run:

    sha256sum -c source.sha256
    sh build-server.sh

The build/tests have been checked on Debian 13/x86_64 with its OpenSSL 3.5 LTS;
other Linux profiles remain unverified. It requires an existing C++20
compiler, Git, CMake >=3.21, OpenSSL >=3.5 (<4), libcurl >=7.85, and nlohmann JSON >=3.11.
If a dependency/version/build fails, STOP and keep the build error. This script
does not install packages, download dependencies, touch routes or stop services.
Keep the datagram BIO API and mutual identity checks; no stream-BIO substitute.

The configured media UDP port must be unused and reachable under your existing
VPS firewall policy. Only this test media socket is public; both synthetic peer
sockets stay on 127.0.0.1. Review any required firewall change yourself before
making it. These tools do not modify a firewall or any WireGuard listener.
Run the transport under an unprivileged operator account; all test ports are
above 1024 and it needs no root privileges or network capabilities.

## 2. Choose your local connection manually

You may disconnect/change your VPN when YOU are ready; doing so may interrupt
your current connection. Continue in these terminals. No command below configures or disconnects it.

On the Mac, from client/:

    ./wgtw_runtime client --config client.cfg

This command joins the supplied VK call and contacts its relay. It was not run
for you. It should report bootstrap_started, bootstrap_ready, then:

    relay_ready IP PORT

Do not type start yet. The allocation stays renewed while you prepare the server,
but startup waiting is bounded to 60 seconds; build the VPS binary beforehand.
If setup fails, retain only the sanitized category/stage/reason/code output.
In this version a hostname-only relay result is explicitly unsupported; no DNS
fallback or direct delivery is attempted. TCP/TLS-only results are also rejected.

## 3. Start the exact permitted server session

On the VPS, from server/, use the public relay IP/PORT just printed by the client:

    python3 operator_probe.py set-relay --address IP --port PORT
    ./wgtw_runtime server --config server.cfg

If server.cfg already exists, inspect/archive that earlier test config yourself
before replacing it; the helper refuses to overwrite it. A new allocation needs
its newly reported relay endpoint. Wait for listening, then type start in the
client terminal. Both processes must report media_ready. Wrong pins, stale relay
addresses or authentication failures must stop the test; no insecure fallback.

## 4. Verify synthetic traffic (no VPN or WireGuard change)

In another VPS terminal, from server/:

    python3 operator_probe.py echo

In another Mac terminal, from client/:

    python3 operator_probe.py check --seconds 15

PASS means exact synthetic 1/2/3/4/1178-byte echo through the whole transport.
It is not a WireGuard handshake, a full-tunnel/leak test or a speed measurement.
The echo exits after its 120-second budget. status in each runtime shows counters,
including cookie_issued/cookie_verified on the server. stop, EOF or Ctrl-C closes
only the process you started. Check closed drained=1 and bootstrap_closed joined=1
where applicable. Reconnect your usual VPN yourself when you want to resume your normal connection.

Bring back sanitized statuses/build errors and whether the exact echo passed.
Keep call links, passwords, private keys and config contents out of logs and uploads.
A frontend follows a verified live path; it is outside this tool.
'''


def prepare(args):
    args.preparation_stage = 'inputs'
    address = ipaddress.IPv4Address(args.vps_address)
    if not 0 < int(address) >> 24 < 224:
        raise ValueError('one unambiguous operator IPv4 address required')
    addresses = [address]
    link = read_input(Path(args.vk_link_file), 2048).removesuffix('\n').removesuffix('\r')
    if not re.fullmatch(r'https://vk\.(ru|com)/call/join/[A-Za-z0-9_-]{1,512}', link):
        raise ValueError('one supported call link required')
    if not 1024 <= args.media_port <= 65535 or args.media_port in (39101,39102,39111,39112):
        raise ValueError('invalid media test port')
    runtime = ROOT/'build/010-external/wgtw_runtime'
    if not runtime.is_file():raise ValueError('client build required')
    out = Path(args.out).resolve()
    out.mkdir(mode=0o700, parents=False, exist_ok=False)
    openssl = '/opt/homebrew/opt/openssl@3/bin/openssl'
    if not Path(openssl).is_file(): openssl = shutil.which('openssl')
    if not openssl: raise ValueError('existing openssl required')
    previous = os.umask(0o077)
    try:
        args.preparation_stage = 'identities'
        fingerprints = {}
        for role in ('client','server'):
            folder = out/role
            folder.mkdir(mode=0o700)
            command([openssl,'req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
                     '-sha256','-nodes','-days','30','-subj','/CN=WGTW operator '+role,
                     '-keyout',str(folder/(role+'-key.pem')),'-out',str(folder/(role+'-cert.pem'))])
            fingerprint = command([openssl,'x509','-in',str(folder/(role+'-cert.pem')),'-noout','-fingerprint','-sha256']).decode()
            fingerprints[role] = fingerprint.split('=',1)[1].strip().replace(':','').lower()
            if not re.fullmatch('[0-9a-f]{64}',fingerprints[role]):raise ValueError('fingerprint format')
            shutil.copyfile(ROOT/'tools/wgtw_runtime/operator_probe.py',folder/'operator_probe.py')
        def config(values):return ''.join(f'{key}={value}\n' for key,value in values.items())
        client = dict(network_mode='external',cert_pem_path='client-cert.pem',key_pem_path='client-key.pem',
                      peer_fingerprint=fingerprints['server'],local_bind_port=39101,wg_peer_port=39102,
                      server_media_address=str(addresses[0]),server_media_port=args.media_port,
                      vk_call_link_file='call-link',vk_setup_timeout_ms=60000)
        server = dict(network_mode='external',cert_pem_path='server-cert.pem',key_pem_path='server-key.pem',
                      peer_fingerprint=fingerprints['client'],local_bind_port=39111,wg_peer_port=39112,
                      server_media_bind_address='0.0.0.0',server_media_bind_port=args.media_port,
                      expected_relay_address='RELAY_ADDRESS',expected_relay_port='RELAY_PORT')
        private_write(out/'client/client.cfg',config(client))
        private_write(out/'client/call-link',link+'\n')
        private_write(out/'server/server.cfg.template',config(server))
        shutil.copyfile(runtime,out/'client/wgtw_runtime')
        (out/'client/wgtw_runtime').chmod(0o700)
        private_write(out/'README.md',GUIDE)
        private_write(out/'build-server.sh',BUILD_SCRIPT)
        pins = {}
        if not args.no_source_bundle:
            args.preparation_stage = 'source_archive'
            pins = bundle_sources(out/'source.tar.gz')
            digest = hashlib.sha256((out/'source.tar.gz').read_bytes()).hexdigest()
            private_write(out/'source.sha256',digest+'  source.tar.gz\n')
        private_write(out/'manifest.json',json.dumps(dict(prepared_offline=True,live_test_run=False,
            linux_build_verified=False,vpn_or_routes_changed=False,dependency_pins=pins),indent=2)+'\n')
    finally:
        os.umask(previous)
    print('Prepared private manual-test bundle. No VK/SSH/VPN/route command was executed.')


if __name__ == '__main__':
    signal.signal(signal.SIGTERM,lambda n,f: (_ for _ in ()).throw(SystemExit(128+n)))
    parser = argparse.ArgumentParser()
    parser.add_argument('--vps-address', required=True)
    parser.add_argument('--vk-link-file', required=True)
    parser.add_argument('--out', required=True)
    parser.add_argument('--media-port', type=int, default=56670)
    parser.add_argument('--no-source-bundle', action='store_true')
    args=parser.parse_args()
    try:
        prepare(args)
    except Exception as error:
        print('Offline preparation stopped: stage='+getattr(args,'preparation_stage','inputs')+' type='+type(error).__name__+'. No connection was attempted.')
        raise SystemExit(1)
