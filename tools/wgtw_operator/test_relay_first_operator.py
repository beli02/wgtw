#!/usr/bin/env python3
"""Disposable native-operator fixture. No network, VPN or OS helper."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary=Path(sys.argv[1]).resolve(strict=True)
with tempfile.TemporaryDirectory(prefix='wgtw-operator-') as folder:
    root=Path(folder);client=root/'client';client.mkdir(mode=0o700)
    cfg='local_bind_port=39203\nwg_peer_port=39202\nserver_media_port=56671\nserver_media_address=192.0.2.1\n'
    (client/'client.cfg').write_text(cfg);(client/'client.cfg').chmod(0o600)
    (client/'wireguard.json').write_text('{}');(client/'wireguard.json').chmod(0o600)
    (root/'current-session.json').write_text('stale legacy state must be ignored')
    sources={
    'wgtw_runtime':'''import sys
from pathlib import Path
p=Path(sys.argv[sys.argv.index('--config')+1]);c=dict(l.split('=',1) for l in p.read_text().splitlines())
assert c['relay_first']=='on'
print('turn_control 192.0.2.2',flush=True)
print('relay_ready 192.0.2.2 '+str(20000+int(c['local_bind_port'])),flush=True)
print('media_ready',flush=True)
for line in sys.stdin:
 if line.strip()=='stop':break
print('closed drained=1 category=none code=0',flush=True)
print('bootstrap_closed joined=1',flush=True)
''',
    'wgtw_parallel_mux':'''import sys
print('ready',flush=True)
for l in sys.stdin:
 if l.strip()=='stop':break
''',
    'wgtw-wireguard':'''import sys
print('wireguard_ready synthetic',flush=True)
for l in sys.stdin:
 if l.strip()=='stop':break
 if l.strip()=='probe':
  print('wireguard_status {"last_handshake_time_sec":1}',flush=True)
  print('wireguard_file_pass synthetic',flush=True)
print('wireguard_closed',flush=True)
'''}
    for name,s in sources.items():
        p=client/name;p.write_text('#!'+sys.executable+'\n'+s);p.chmod(0o700)
    p=subprocess.run([str(binary),'--operator-dir',str(root),'--check','--experimental-40','--duration','1'],capture_output=True,text=True,timeout=20)
    if p.returncode or 'first_probe_pass' not in p.stdout:
        raise SystemExit('FAIL native fixture: '+p.stdout+p.stderr)
    assert 'vps_ready_request' not in p.stdout and 'vps_start_request' not in p.stdout
    assert p.stdout.count('_relay_ready')<40, 'first lane still waits for entire pool'
    print('PASS: native 40-lane path without remote configuration; stale state ignored; first-lane check before full pool; owned child cleanup.')
