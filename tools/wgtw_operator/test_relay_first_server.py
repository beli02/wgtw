import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[2]
SERVER = ROOT / "tools" / "wgtw_operator" / "relay_first_server.py"
sys.path.insert(0, str(SERVER.parent))
from relay_first_server import decode_worker_line


class RelayFirstServerTests(unittest.TestCase):
    def run_fixture(self, runtime_body, expected_returncode=None, shared=True):
        with tempfile.TemporaryDirectory(prefix="wgtw-relay-server-test-") as directory:
            root = Path(directory)
            config = root / "server.cfg"
            config.write_text("cert_pem_path=fixture\n", encoding="ascii")
            mux = root / "mux.py"
            mux.write_text(textwrap.dedent(
                """\
                #!/usr/bin/env python3
                import sys
                print("ready", flush=True)
                for line in sys.stdin:
                    if line.strip() == "stop":
                        break
                print("closed", flush=True)
                """
            ), encoding="ascii")
            runtime = root / "runtime.py"
            runtime.write_text("#!/usr/bin/env python3\n" + runtime_body, encoding="ascii")
            mux.chmod(0o700)
            runtime.chmod(0o700)
            command = [
                sys.executable, str(SERVER), "--config", str(config),
                "--runtime", str(runtime), "--mux", str(mux), "--lanes", "3",
            ]
            if shared:
                command.append("--shared-engine")
            process = subprocess.Popen(command, stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, text=True)
            try:
                output, _ = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.send_signal(signal.SIGTERM)
                output, _ = process.communicate(timeout=5)
            if expected_returncode is not None:
                self.assertEqual(process.returncode, expected_returncode, output)
            return output

    def test_decodes_each_shared_record_in_one_write(self):
        chunk = (
            b"lane_listening index=0\n"
            b"lane_listening index=1\n"
            b"lane_listening index=2\n"
        )
        records = [line for line in chunk.splitlines() if line]
        decoded = [decode_worker_line(line, None) for line in records]
        self.assertEqual(decoded, [
            (0, b"listening", b"listening"),
            (1, b"listening", b"listening"),
            (2, b"listening", b"listening"),
        ])

    def test_decodes_records_with_detail_remainders(self):
        self.assertEqual(
            decode_worker_line(b"lane_media_ready index=0", None),
            (0, b"media_ready", b"media_ready"),
        )
        self.assertEqual(
            decode_worker_line(b"lane_status index=2 probes_sent=4 probe_replies=4", None),
            (2, b"status", b"status probes_sent=4 probe_replies=4"),
        )
        self.assertEqual(
            decode_worker_line(b"lane_relay_ready index=5 198.51.100.42 49153", None),
            (5, b"relay_ready", b"relay_ready 198.51.100.42 49153"),
        )

    def test_ignores_untagged_records(self):
        self.assertEqual(
            decode_worker_line(b"lane 0 media_ready", None),
            (None, b"lane 0 media_ready", b"lane 0 media_ready"),
        )
        self.assertEqual(
            decode_worker_line(b"media_ready", None),
            (None, b"media_ready", b"media_ready"),
        )

    def test_reports_shared_lane_failure(self):
        self.assertEqual(
            decode_worker_line(b"lane_failed index=1 degraded", None),
            (1, b"failed", b"failed degraded"),
        )
        self.assertEqual(
            decode_worker_line(b"lane_failed index=0 category=local_port_bind code=48", None),
            (0, b"failed", b"failed category=local_port_bind code=48"),
        )
        output = self.run_fixture(textwrap.dedent(
            """\
            import sys
            sys.stdout.write("lane_failed index=1 degraded\\n")
            sys.stdout.flush()
            for line in sys.stdin:
                if line.strip() == "stop":
                    break
            """
        ), expected_returncode=1)
        self.assertIn("relay_first_server_failed", output)

    def test_decodes_per_lane_records(self):
        self.assertEqual(
            decode_worker_line(b"failed category=local_port_bind code=48", 3),
            (3, b"failed", b"failed category=local_port_bind code=48"),
        )
        self.assertEqual(
            decode_worker_line(b"listening", 2),
            (2, b"listening", b"listening"),
        )

    def test_reports_per_lane_failure(self):
        output = self.run_fixture(textwrap.dedent(
            """\
            import sys
            sys.stdout.write("failed category=local_port_bind code=48\\n")
            sys.stdout.flush()
            for line in sys.stdin:
                if line.strip() == "stop":
                    break
            """
        ), expected_returncode=1, shared=False)
        self.assertIn("relay_first_server_failed", output)


if __name__ == "__main__":
    unittest.main()
