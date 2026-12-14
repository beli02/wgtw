#!/usr/bin/env python3
"""Synthetic input/output checks for offline operator tooling; no live endpoints."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile


def require(condition):
    if not condition: raise RuntimeError('operator preparation assertion failed')


def run(command, expected=0):
    result = subprocess.run(command, capture_output=True, text=True, timeout=12)
    require(result.returncode == expected)
    return result.stdout


def check_detached_archive(source, directory):
    # Tiny local repository reproduces the actual dependency layout: detached
    # HEAD, no refs. No download, global Git config or real dependency mutation.
    root = directory/'archive-source'
    root.mkdir()
    for name in ['README.md', 'docs/architecture.md', 'docs/benchmarks.md']:
        path = root/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('synthetic public source\n')
    dep = root/'dependency'
    run(['git','init','-q',str(dep)])
    (dep/'notice.txt').write_text('synthetic dependency notice\n')
    run(['git','-C',str(dep),'add','notice.txt'])
    run(['git','-C',str(dep),'-c','core.hooksPath=/dev/null','-c','user.name=WGTW fixture',
         '-c','user.email=fixture@example.invalid','commit','-qm','synthetic'])
    branch = run(['git','-C',str(dep),'symbolic-ref','HEAD']).strip()
    head = run(['git','-C',str(dep),'rev-parse','HEAD']).strip()
    run(['git','-C',str(dep),'checkout','-q','--detach'])
    run(['git','-C',str(dep),'update-ref','-d',branch])
    spec = importlib.util.spec_from_file_location('offline_prepare',source/'prepare_operator.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.ROOT, module.DEPS = root, [('dependency',head)]
    archive = directory/'synthetic-source.tar.gz'
    require(module.bundle_sources(archive)=={'dependency':head})
    extracted = directory/'extracted'
    with tarfile.open(archive,'r:gz') as bundle:
        bundle.extractall(extracted,filter='data')
    copied = extracted/'wgtw/dependency'
    require((copied/'.git/refs').is_dir())
    require(run(['git','-C',str(copied),'rev-parse','HEAD']).strip()==head)
    require(run(['git','-C',str(copied),'diff','HEAD'])=='')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build-dir', required=True)
    args = parser.parse_args()
    source = Path(__file__).resolve().parent
    build = Path(args.build_dir).resolve()
    with tempfile.TemporaryDirectory(prefix='wgtw-operator-') as tmp:
        directory = Path(tmp)
        check_detached_archive(source,directory)
        link = directory/'link'
        link.write_text('https://vk.ru/call/join/synthetic-operator-link\n')
        link.chmod(0o600)
        output = directory/'prepared'
        text = run([sys.executable,str(source/'prepare_operator.py'),'--vps-address','203.0.113.42','--vk-link-file',str(link),
                    '--out',str(output),'--no-source-bundle'])
        require('203.0.113.42' not in text and 'synthetic-operator-link' not in text)
        manifest = json.loads((output/'manifest.json').read_text())
        require(manifest['prepared_offline'] and not manifest['live_test_run'] and not manifest['vpn_or_routes_changed'])
        for path in output.rglob('*'):
            require(stat.S_IMODE(path.stat().st_mode) & 0o077 == 0)
        client = output/'client'
        server = output/'server'
        run([str(build/'external_component_test'),'parse-client',str(client/'client.cfg')])
        command = [sys.executable,str(server/'operator_probe.py'),'set-relay','--config',str(server/'server.cfg'),
                   '--address','203.0.113.43','--port','49180']
        run(command)
        run([str(build/'external_component_test'),'parse-server',str(server/'server.cfg')])
        before = (server/'server.cfg').read_bytes()
        run(command,1);require((server/'server.cfg').read_bytes()==before)
        run([sys.executable,str(source/'prepare_operator.py'),'--vps-address','203.0.113.42','--vk-link-file',str(link),
             '--out',str(output),'--no-source-bundle'],1)
        # Exercise the exact manual echo/check helpers using two owned loopback
        # ports; the test never starts an external-profile runtime to a doc IP.
        ports = []
        for _ in range(2):
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                sock.bind(('127.0.0.1',0));ports.append(sock.getsockname()[1])
        require(ports[0]!=ports[1])
        echo = subprocess.Popen([sys.executable,'-u',str(server/'operator_probe.py'),'echo','--seconds','2',
                                 '--bind-port',str(ports[0]),'--runtime-port',str(ports[1])],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            require(echo.stdout.readline().startswith('Synthetic echo listening'))
            text = run([sys.executable,str(client/'operator_probe.py'),'check','--seconds','1',
                        '--bind-port',str(ports[1]),'--runtime-port',str(ports[0])])
            require(text.startswith('PASS: exact synthetic echo'))
            require(echo.wait(timeout=4)==0)
        finally:
            if echo.poll() is None:echo.kill();echo.wait(timeout=3)
            echo.stdout.close();echo.stderr.close()
    print('PASS: offline archive, inputs, config parsing/permissions/no-overwrite, bounded loopback synthetic helpers')


if __name__ == '__main__':
    main()
