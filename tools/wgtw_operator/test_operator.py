import argparse
import copy
import os
from pathlib import Path
import tempfile
import selectors
import sys
import time
import unittest
from unittest.mock import patch

import common
import vps_control


class InputTests(unittest.TestCase):
    def test_protected_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);path=root/'data';path.write_bytes(b'ok');path.chmod(0o600)
            self.assertEqual(common.protected(path,8),b'ok')
            path.chmod(0o644)
            with self.assertRaises(ValueError):common.protected(path,8)
            path.chmod(0o600);link=root/'link';link.symlink_to(path)
            with self.assertRaises(OSError):common.protected(link,8)
            fifo=root/'fifo';os.mkfifo(fifo,0o600);before=time.monotonic()
            with self.assertRaises(ValueError):common.protected(fifo,8)
            self.assertLess(time.monotonic()-before,0.5)
            with self.assertRaises(ValueError):common.protected(path,1)

    def test_endpoint_and_identity_bounds(self):
        self.assertEqual(common.endpoint('203.0.113.42',50000),('203.0.113.42',50000))
        for address,port in [('relay.invalid',50000),('0.0.0.0',50000),('224.0.0.1',50000),('::1',50000),('127.0.0.1',0),('127.0.0.1',True)]:
            with self.subTest(address=address,port=port):
                with self.assertRaises((ValueError,TypeError)):common.endpoint(address,port)
        for value in ['../session','a'*31,'g'*32,'a'*33,False]:
            with self.assertRaises(ValueError):common.session_id(value)

    def test_network_scope(self):
        valid=dict(mtu=1120,client_bind_port=39201,client_wg_port=39202,server_bind_port=39211,server_wg_port=39212,server_media_port=56671,probe_port=7081,client_ip='10.203.250.2',server_ip='10.203.250.1')
        self.assertEqual(common.network(valid),valid)
        for field,value in [('mtu',1500),('server_media_port',22),('client_ip','203.0.113.1'),('client_ip','10.203.250.1'),('server_ip','10.203.251.1')]:
            changed=copy.copy(valid);changed[field]=value
            with self.subTest(field=field,value=value):
                with self.assertRaises(ValueError):common.network(changed)

    def test_atomic_private_state(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'state'
            common.atomic_json(path,dict(sequence=1))
            self.assertEqual(common.read_json(path),dict(sequence=1))
            common.atomic_json(path,dict(sequence=2))
            self.assertEqual(common.read_json(path),dict(sequence=2))
            self.assertFalse(path.stat().st_mode&0o077)


class SessionOwnershipTests(unittest.TestCase):
    def test_stale_stop_and_heartbeat_cannot_mutate_current_session(self):
        for action in ['stop','heartbeat','status']:
            with self.subTest(action=action),tempfile.TemporaryDirectory() as directory:
                with patch.object(vps_control,'RUN',Path(directory)),patch.object(vps_control,'ensure_runtime'),patch.object(vps_control,'read_json',return_value=dict(id='a'*32)),patch.object(vps_control,'command') as command,patch.object(vps_control,'atomic_json') as write:
                    with self.assertRaisesRegex(ValueError,'stale_session'):
                        vps_control.dispatch(argparse.Namespace(action=action,id='b'*32))
                    command.assert_not_called();write.assert_not_called()

    def test_bad_endpoint_fails_before_platform_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(vps_control,'RUN',Path(directory)),patch.object(vps_control,'ensure_runtime'),patch.object(vps_control,'command') as command:
                with self.assertRaises(ValueError):vps_control.dispatch(argparse.Namespace(action='start',address='relay.invalid',port=50000))
                command.assert_not_called()


if __name__=='__main__':unittest.main()
