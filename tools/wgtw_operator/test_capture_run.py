"""Synthetic subprocess evidence for archival; no real operator/network access."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

from capture_run import private_read, resource_line


class CaptureTests(unittest.TestCase):
    def test_distinct_diagnostics_and_old_telemetry(self):
        sample = {'elapsed': 2, 'resources': {'session': {'cpu_cores': 0.5,
                  'memory_current_bytes': 1048576}}, 'server_mux': {'drops': {'expired': 7},
                  'socket_io': {'kernel_drops': 9, 'send_blocked': 3, 'receive_batch_limit': 32},
                  'scheduler': {'timer_delay': {'max_us': 2500}}}}
        line = resource_line(sample)
        for expected in ('kernel intake drops 9', 'pacing expired 7', 'send blocked 3',
                         'timer delay max 2.50ms', 'RX batch limit 32'):
            self.assertIn(expected, line)
        sample['server_mux'] = {}
        line = resource_line(sample)
        self.assertIn('kernel intake drops ?', line)
        self.assertIn('send blocked ?', line)
        self.assertIn('timer delay max ?', line)

    def test_reject_shared_or_symlink_input(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'input'
            path.write_text('synthetic')
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                private_read(path)
            path.chmod(0o600)
            link = Path(temp) / 'link'
            link.symlink_to(path)
            with self.assertRaises(OSError):
                private_read(link)

    def archive_case(self, root, lanes):
        profile = root / 'profile'
        profile.mkdir(mode=0o700)
        for name, data in [('session.log', 'previous synthetic run'), ('metrics.json', '{"samples":[]}'), ('terminal.json', '{"events":[],"previous":true}')]:
            p = profile / name
            p.write_text(data)
            p.chmod(0o600)
        fake = root / 'synthetic-operator'
        fake.write_text('#!' + sys.executable + '\n' + '''import sys,json,os,time
from pathlib import Path
profile=Path(sys.argv[sys.argv.index('--operator-dir')+1]);samples=[]
assert f'--experimental-{lanes}' in sys.argv
assert sys.argv[-2:]==['--metrics-interval','2']
for i in range(1,6):
 samples.append({'sample_monotonic_us':i,'elapsed':i,'resources':{'session':{'cpu_cores':0.5,'memory_current_bytes':1048576}}})
 for name,data in [('metrics.json',json.dumps({'samples':samples[-2:]})),('session.log','synthetic run finished'),('terminal.json',json.dumps({'events':[{'component':'mux','exit_code':1,'fault':{'operation':'receive','code':111}}]}))]:
  temporary=profile/(name+'.tmp')
  fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
  with os.fdopen(fd,'w') as stream:stream.write(data)
  os.replace(temporary,profile/name)
 time.sleep(0.7)
'''.replace('{lanes}', str(lanes)))
        fake.chmod(0o700)
        proc = subprocess.run([sys.executable, str(Path(__file__).with_name('capture_run.py')),
            '--binary', str(fake), '--operator-dir', str(profile),
            '--results-dir', str(root / 'results'), '--lanes', str(lanes)],capture_output=True,text=True,timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        folder, = (root / 'results').iterdir()
        self.assertIn(f'-{lanes}-hooks-', folder.name)
        samples = [json.loads(line) for line in (folder / 'samples.jsonl').read_text().splitlines()]
        self.assertEqual([s['sample_monotonic_us'] for s in samples], list(range(1, 6)))
        self.assertEqual(json.loads((folder / 'metrics.json').read_text())['samples'][-1]['elapsed'], 5)
        self.assertEqual((folder / 'previous-session.log').read_text(), 'previous synthetic run')
        self.assertEqual((folder / 'session.log').read_text(), 'synthetic run finished')
        self.assertTrue(json.loads((folder / 'previous-terminal.json').read_text())['previous'])
        self.assertEqual(json.loads((folder / 'terminal.json').read_text())['events'][0]['fault']['code'], 111)
        run = json.loads((folder / 'run.json').read_text())
        self.assertEqual(run['lanes'], lanes)
        self.assertEqual(run['unique_samples_observed'], 5)
        for path in folder.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_archive_and_rolling_samples(self):
        with tempfile.TemporaryDirectory() as temp:
            self.archive_case(Path(temp), 30)

    def test_archive_lanes_40(self):
        with tempfile.TemporaryDirectory() as temp:
            self.archive_case(Path(temp), 40)

    def test_reject_unknown_lane_profile(self):
        with tempfile.TemporaryDirectory() as temp:
            proc = subprocess.run([sys.executable, str(Path(__file__).with_name('capture_run.py')),
                '--binary', sys.executable, '--operator-dir', temp,
                '--results-dir', str(Path(temp) / 'results'), '--lanes', '29'],
                capture_output=True, text=True, timeout=15)
            self.assertNotEqual(proc.returncode, 0)


if __name__ == '__main__':
    unittest.main()
