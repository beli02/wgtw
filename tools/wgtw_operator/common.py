"""Bounded operator data. No key/config values are included in error messages."""
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import uuid


def protected(path, cap=8192, uid=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != (os.geteuid() if uid is None else uid) or info.st_mode & 0o077:
            raise ValueError('protected_file_required')
        data = stream.read(cap + 1)
        if not data or len(data) > cap:
            raise ValueError('file_bounds')
        return data


def read_json(path, cap=8192, uid=None):
    result = json.loads(protected(path, cap, uid))
    if not isinstance(result, dict):
        raise ValueError('json_object_required')
    return result


def atomic_json(path, value, mode=0o600, uid=None):
    path = Path(path)
    tmp = path.with_name(path.name + '.' + uuid.uuid4().hex)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, separators=(',', ':'))
            stream.write('\n');stream.flush();os.fsync(stream.fileno())
        if uid is not None:
            os.chown(tmp, uid, -1)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


MAX_LANES = 30


def lane_local_port(index, server=False):
    if index < 2:
        return (39213 if server else 39203) + index
    return (39400 if server else 39300) + index


def endpoint(address, port):
    parsed = ipaddress.IPv4Address(address)
    if str(parsed) != address or not 0 < int(parsed) >> 24 < 224 or isinstance(port, bool) or not isinstance(port, int) or not 1024 <= port <= 65535:
        raise ValueError('invalid_relay_endpoint')
    return str(parsed), port


def session_id(value):
    if not isinstance(value, str) or not re.fullmatch('[0-9a-f]{32}', value):
        raise ValueError('invalid_session_id')
    return value


def network(value):
    fixed = dict(mtu=1120, client_bind_port=39201, client_wg_port=39202,
                 server_bind_port=39211, server_wg_port=39212, server_media_port=56671, probe_port=7081)
    if any(value.get(key) != expected for key, expected in fixed.items()):
        raise ValueError('invalid_fixed_ports_or_mtu')
    client, server = ipaddress.IPv4Address(value['client_ip']), ipaddress.IPv4Address(value['server_ip'])
    private = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
    if client == server or not any(client in n and server in n for n in private) or ipaddress.ip_network(str(client)+'/30', strict=False) != ipaddress.ip_network(str(server)+'/30', strict=False):
        raise ValueError('invalid_test_addresses')
    return {**fixed, 'client_ip': str(client), 'server_ip': str(server)}


def public_key(value):
    if not isinstance(value, str) or len(value) != 44:
        raise ValueError('invalid_public_key')
    raw = base64.b64decode(value, validate=True)
    if len(raw) != 32 or not any(raw):
        raise ValueError('invalid_public_key')
    return value


def delivery_weights(ports, previous, current):
    """Compare paired mux counters across samples. Keep a low-rate trial share."""
    old_tx, old_rx = previous
    tx, rx = current
    for local, remote in ports:
        sent = tx.get(str(local), 0) - old_tx.get(str(local), 0)
        delivered = rx.get(str(remote), 0) - old_rx.get(str(remote), 0)
        if sent >= 128 and delivered >= 0:
            yield local, max(1, min(4, round(4 * delivered / sent)))
