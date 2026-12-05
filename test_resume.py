from pathlib import Path
import json
import math
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

CHUNK = 900


class TestUDPResume(unittest.TestCase):
    """Resume an interrupted UDP transfer: `udp-client --resume` is simply rerun after a failure."""

    @classmethod
    def setUpClass(cls):
        cls.base = Path(__file__).resolve().parent
        cls.program = cls.base / "transfer.py"
        cls.sample = cls.base / "sample.txt"
        cls.size = cls.sample.stat().st_size
        cls.chunks = math.ceil(cls.size / CHUNK)
        cls.env = dict(os.environ, TRANSFER_KEY=secrets.token_hex(32))
        cls.port = 8461

    def setUp(self):
        self.out = Path(tempfile.mkdtemp(prefix="resume_test_"))
        self.server = None

    def tearDown(self):
        self.stop_server()
        shutil.rmtree(self.out, ignore_errors=True)

    def start_server(self):
        self.server = subprocess.Popen(
            [sys.executable, "-u", str(self.program), "udp-server",
             "--port", str(self.port), "--out", str(self.out)],
            cwd=self.base, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(0.5)

    def stop_server(self):
        """Stop the server and return everything it printed."""
        out = ""
        if self.server:
            if self.server.poll() is None:
                self.server.terminate()
                self.server.wait(timeout=5)
            out = self.server.stdout.read()
            self.server.stdout.close()
            self.server = None
        return out

    def client(self, *extra):
        proc = subprocess.run(
            [sys.executable, str(self.program), "udp-client", "--port", str(self.port),
             "--file", str(self.sample), *extra],
            cwd=self.base, env=self.env, capture_output=True, text=True, timeout=60)
        log = json.loads(proc.stdout.strip().splitlines()[-1]) if proc.stdout.strip() else {}
        return proc, log

    def partials(self):
        return list(self.out.glob("*.part"))

    def finished(self):
        return [p for p in self.out.glob("*_sample.txt")]

    def test_01_resume_after_interruption(self):
        self.start_server()
        proc, log = self.client("--resume", "--abort-after", "10")
        self.assertEqual(proc.returncode, 3)
        self.assertTrue(log["aborted"])
        self.assertEqual(len(self.partials()), 1)
        self.assertEqual(self.partials()[0].stat().st_size, 10 * CHUNK)
        self.assertEqual(self.finished(), [])

        proc, log = self.client("--resume")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(log["resumed_from"], 10 * CHUNK)
        self.assertEqual(log["bytes"], self.size - 10 * CHUNK)   # only the missing part was sent

        out = self.stop_server()
        self.assertIn('"verified": true', out)
        self.assertEqual(self.partials(), [])
        done = self.finished()
        self.assertEqual(len(done), 1)
        self.assertEqual(done[0].read_bytes(), self.sample.read_bytes())

    def test_02_resume_survives_server_restart(self):
        self.start_server()
        self.client("--resume", "--abort-after", "25")
        self.stop_server()
        self.assertEqual(self.partials()[0].stat().st_size, 25 * CHUNK)

        self.start_server()
        proc, log = self.client("--resume")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(log["resumed_from"], 25 * CHUNK)
        self.stop_server()
        self.assertEqual(self.finished()[0].read_bytes(), self.sample.read_bytes())

    def test_03_corrupt_partial_is_rejected_then_restarts(self):
        self.start_server()
        self.client("--resume", "--abort-after", "5")
        part = self.partials()[0]
        data = bytearray(part.read_bytes())
        data[0] ^= 0xFF                      # damage the saved bytes
        part.write_bytes(bytes(data))

        proc, _ = self.client("--resume")    # hash check at the end must catch it
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("mismatch", proc.stderr.lower())
        self.assertEqual(self.partials(), [], "bad partial must be discarded")
        self.assertEqual(self.finished(), [])

        proc, log = self.client("--resume")  # next attempt starts clean and succeeds
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(log["resumed_from"], 0)
        self.stop_server()
        self.assertEqual(self.finished()[0].read_bytes(), self.sample.read_bytes())

    def test_04_resume_when_only_end_is_missing(self):
        self.start_server()
        self.client("--resume", "--abort-after", str(self.chunks))   # every data chunk sent, no END
        self.assertEqual(self.partials()[0].stat().st_size, self.size)

        proc, log = self.client("--resume")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(log["resumed_from"], self.size)
        self.assertEqual(log["bytes"], 0)
        self.stop_server()
        self.assertEqual(self.finished()[0].read_bytes(), self.sample.read_bytes())

    def test_05_without_resume_flag_nothing_is_kept(self):
        self.start_server()
        proc, log = self.client()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(log["resumed_from"], 0)
        self.stop_server()
        self.assertEqual(self.partials(), [])
        self.assertEqual(self.finished()[0].read_bytes(), self.sample.read_bytes())


if __name__ == "__main__":
    unittest.main()
