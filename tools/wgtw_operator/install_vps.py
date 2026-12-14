#!/usr/bin/env python3
"""One root setup for the reviewed single-peer profile; no default-route/NAT work."""
import json
import os
from pathlib import Path
import pwd
import subprocess

from common import atomic_json, network, protected, public_key, read_json

BASE=Path('/opt/wgtw')


def call(args, data=None):
    result=subprocess.run(args,input=data,capture_output=True,check=True)
    return result.stdout


def put(path,data,mode=0o600,owner=None):
    path=Path(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as stream:stream.write(data if isinstance(data,bytes) else data.encode())
    path.chmod(mode)
    if owner is not None:os.chown(path,owner.pw_uid,owner.pw_gid)


def main():
    if os.geteuid()!=0:raise ValueError('root_setup_required')
    os.umask(0o077)
    selected=read_json(BASE/'control/install.json',uid=0)
    n=network(selected['network']);client_key=public_key(selected['client_public_key'])
    account=pwd.getpwnam('wgtw')
    (BASE/'server').chmod(0o700);os.chown(BASE/'server',account.pw_uid,account.pw_gid)
    private=BASE/'keys/server.key'
    if not private.exists():put(private,call(['wg','genkey']))
    secret=protected(private,256,0)
    server_key=public_key(call(['wg','pubkey'],data=secret).decode().strip())
    private_text=secret.decode().strip()
    text='[Interface]\nListenPort = 39212\nPrivateKey = '+private_text+'\n\n[Peer]\nPublicKey = '+client_key+'\nAllowedIPs = '+n['client_ip']+'/32\nEndpoint = 127.0.0.1:39211\n'
    put(BASE/'keys/server.conf',text)
    atomic_json(BASE/'control/profile.json',dict(network=n,client_public_key=client_key,server_public_key=server_key,client_transport_pin=selected['client_transport_pin']))
    run=Path('/run/wgtw');run.mkdir(mode=0o711,exist_ok=True);run.chmod(0o711)
    app=run/'app';app.mkdir(mode=0o700,exist_ok=True);os.chown(app,account.pw_uid,account.pw_gid)
    wg='''[Unit]
Description=WGTW single-peer WireGuard interface
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
UMask=0077
ExecStart=/usr/bin/python3 /opt/wgtw/control/vps_control.py wg-up
ExecStop=/usr/bin/python3 /opt/wgtw/control/vps_control.py wg-down
TimeoutStartSec=30
TimeoutStopSec=20
[Install]
WantedBy=multi-user.target
'''
    probe='''[Unit]
Description=WGTW private tunnel transfer check
Requires=wgtw-wireguard.service
After=wgtw-wireguard.service
PartOf=wgtw-wireguard.service
[Service]
Type=simple
User=wgtw
Group=wgtw
UMask=0077
ExecStart=/usr/bin/python3 /opt/wgtw/bin/probe_server.py --address='''+n['server_ip']+'''
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
MemoryMax=64M
TasksMax=8
[Install]
WantedBy=multi-user.target
'''
    session='''[Unit]
Description=WGTW managed pinned relay session
Requires=wgtw-wireguard.service wgtw-probe.service
After=wgtw-wireguard.service wgtw-probe.service
[Service]
Type=simple
UMask=0077
ExecStart=/usr/bin/python3 /opt/wgtw/control/vps_session.py
ExecStopPost=/usr/bin/python3 /opt/wgtw/control/vps_session.py --cleanup-exit
TimeoutStopSec=10
KillMode=mixed
Restart=no
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=/run/wgtw
MemoryMax=384M
TasksMax=64
'''
    for name,value in [('wireguard',wg),('probe',probe),('session',session)]:
        path=Path('/etc/systemd/system')/('wgtw-'+name+'.service')
        if path.exists() and 'WGTW' not in path.read_text():raise ValueError('unrelated_unit_exists')
        put(path,value,0o644)
    call(['systemctl','daemon-reload'])
    call(['systemctl','enable','--now','wgtw-wireguard.service','wgtw-probe.service'])
    print(json.dumps(dict(server_public_key=server_key,wireguard_ready=True,probe_ready=True)))


if __name__=='__main__':
    try:main()
    except Exception as error:
        print(json.dumps(dict(error=type(error).__name__,stage='wireguard_setup_failed')))
        raise SystemExit(1)
