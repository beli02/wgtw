import contextlib
import copy
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

import vps_control
import vps_session
from common import delivery_weights


class ParallelSessionTests(unittest.TestCase):
    def test_stop_post_attempts_both_exact_rules_and_nat(self):
        sid = 'b' * 32
        with patch.object(vps_session, 'read_json', return_value={'id': sid, 'address2': '203.0.113.4'}), \
                patch.object(vps_session, 'delete_tag', side_effect=[RuntimeError('fixture'), None]) as delete, \
                patch.object(vps_session, 'remove_exit') as remove:
            with self.assertRaisesRegex(RuntimeError, 'session_cleanup_failed'):
                vps_session.cleanup_exit()
        self.assertEqual([call.args[0] for call in delete.call_args_list],
                         vps_session.media_tags(sid, 2))
        remove.assert_called_once_with()

    def test_second_endpoint_validation(self):
        first = ('203.0.113.4', 50000)
        self.assertEqual(vps_control.session_endpoints(*first), [first])
        second = ('203.0.113.4', 50001)
        self.assertEqual(vps_control.session_endpoints(*first, *second), [first, second])
        for address, port in ((first[0], None), (None, first[1]), first):
            with self.subTest(address=address, port=port), self.assertRaises(ValueError):
                vps_control.session_endpoints(*first, address, port)

    def test_pool_bounds_and_delivery_weight(self):
        first = ('203.0.113.4', 50000)
        pool = [[first[0], first[1] + i] for i in range(1, 30)]
        self.assertEqual(len(vps_control.session_endpoints(*first, pool=pool)), 30)
        for bad in (pool + [[first[0], 50030]], [*pool[:-1], list(first)]):
            with self.assertRaises(ValueError):
                vps_control.session_endpoints(*first, pool=bad)
        with patch.object(vps_control, 'command', return_value='TasksMax=32\nMemoryMax=201326592\n'):
            self.assertEqual(vps_control.pool_capacity(), 16)
        ports = [(1001, 2001), (1002, 2002)]
        current = {'1001': 512, '1002': 512}, {'2001': 0, '2002': 512}
        self.assertEqual(list(delivery_weights(ports, ({}, {}), current)), [(1001, 1), (1002, 4)])

    def test_parallel_readiness_rules_and_cleanup(self):
        self.run_supervisor(2)

    def test_pool_isolates_lease_disabled_lane(self):
        self.run_supervisor(4)

    def run_supervisor(self, count):
        session = dict(id='a' * 32, address='203.0.113.4', port=50000,
                       address2='203.0.113.4', port2=50001)
        if count > 2:
            session.pop('address2')
            session.pop('port2')
            session['pool'] = [['203.0.113.4', 50000 + i] for i in range(1, count)]
        lease = dict(id=session['id'], sequence=0)
        network = dict(server_bind_port=39211, server_wg_port=39212,
                       server_media_port=56671)
        profile = dict(network=network, client_transport_pin='fixture')
        statuses = []
        handlers = {}
        actual_popen = subprocess.Popen
        runner = """
import sys
import time
role, delay = sys.argv[1:]
if role == 'mux':
    print('ready', flush=True)
else:
    time.sleep(float(delay))
    print('listening', flush=True)
    time.sleep(0.2)
    print('media_ready', flush=True)
for line in sys.stdin:
    if line == 'stop\\n':
        if role == 'lane':
            print('closed drained=1', flush=True)
        break
"""

        def start_child(args, **options):
            is_mux = Path(args[0]).name == 'wgtw_parallel_mux'
            delay = '0.1' if args[-1].endswith('-1.cfg') else '0.5'
            return actual_popen([sys.executable, '-u', '-c', runner,
                                 'mux' if is_mux else 'lane', delay],
                                stdin=options['stdin'], stdout=options['stdout'],
                                stderr=options['stderr'])

        def record(path, status):
            statuses.append(copy.deepcopy(status))
            if status['state'] == 'running':
                if count > 2 and not lease.get('disabled'):
                    lease.update(sequence=1, disabled=1, weights='1444')
                else:
                    handlers[signal.SIGTERM](None, None)

        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            root = Path(directory)
            (root/'app').mkdir()
            for name, value in [('RUN', root), ('BASE', root)]:
                stack.enter_context(patch.object(vps_session, name, value))
            stack.enter_context(patch.object(vps_session, 'read_json', side_effect=lambda path, uid: (
                session if path.name == 'session.json' else lease)))
            stack.enter_context(patch.object(vps_session, 'profile', return_value=profile))
            stack.enter_context(patch.object(vps_session, 'input_chain', return_value=['inet', 'filter', 'input']))
            stack.enter_context(patch.object(vps_session, 'atomic_json', side_effect=record))
            stack.enter_context(patch.object(vps_session.subprocess, 'Popen', side_effect=start_child))
            stack.enter_context(patch.object(vps_session.signal, 'signal',
                                              side_effect=lambda number, handler: handlers.update({number: handler})))
            stack.enter_context(patch.object(vps_session.pwd, 'getpwnam',
                                              return_value=types.SimpleNamespace(pw_uid=1, pw_gid=1)))
            stack.enter_context(patch.object(vps_session.os, 'fchown'))
            stack.enter_context(patch.object(vps_session.os, 'umask'))
            command = stack.enter_context(patch.object(vps_session, 'command'))
            delete = stack.enter_context(patch.object(vps_session, 'delete_tag'))
            vps_session.run()
            self.assertEqual(list((root/'app').iterdir()), [])

        self.assertEqual(command.call_count, count)
        for idx, invocation in enumerate(command.call_args_list):
            rule = invocation.args[0]
            self.assertEqual(rule[rule.index('sport') + 1], str(50000 + idx))
            self.assertEqual(rule[rule.index('dport') + 1], str(56671 + idx))
        tags = vps_session.media_tags(session['id'], count)
        self.assertEqual([call.args[0] for call in delete.call_args_list], ([tags[0]] if count > 2 else []) + tags)
        if count > 2:
            self.assertTrue(any(
                status['state'] == 'running' and
                [lane['state'] for lane in status['lanes']] == ['failed', 'running', 'running', 'running']
                for status in statuses))
        listening = next(status for status in statuses if status['state'] == 'listening')
        self.assertTrue(all(lane['state'] in ('listening', 'running') for lane in listening['lanes']))
        running = next(status for status in statuses if status['state'] == 'running')
        self.assertTrue(all(lane['state'] == 'running' for lane in running['lanes']))
        self.assertTrue(statuses[-1]['drained'])
        self.assertTrue(statuses[-1]['rule_removed'])


if __name__ == '__main__':
    unittest.main()
