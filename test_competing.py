"""Competing-traffic test: a main transfer runs while a second TCP transfer runs at the same time.

The course guide asks for "another TCP transfer sharing the link" with the main (TCP and UDP) transfer. This test runs
each main protocol (TCP, UDP) alone, then again with a competing TCP transfer started at the same moment, under the
WiFi condition (30 Mbit/s, 15 ms, 1 % loss). It checks that every transfer finishes with a matching SHA-256 and that the
main transfer is not starved, and it prints how much slower the main transfer became (a simple fairness number).

LIMIT: transfer.py makes network conditions with sleep() inside each client, so the two flows do NOT share one real
bottleneck. This test shows they coexist on the servers without corruption or starvation; it cannot show them
splitting bandwidth. A real shared link needs an emulator (see README).

Run:  python -m unittest test_competing -v        (about 30 s)
"""
from pathlib import Path
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

TCP_PORT, UDP_PORT = 8471, 8472
WIFI = ['--speed', '30', '--delay', '15']
MAX_SLOWDOWN = 3.0   # the main transfer may take at most 3x as long with a competitor as alone


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(65536), b''):
            h.update(block)
    return h.hexdigest()


class TestCompetingTraffic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = Path(__file__).resolve().parent
        cls.program = cls.base / "transfer.py"
        cls.tmp = Path(tempfile.mkdtemp(prefix="competing_"))
        subprocess.run([sys.executable, str(cls.base / "setup_local.py")], cwd=cls.tmp, check=True, capture_output=True)
        cls.env = dict(os.environ, TRANSFER_KEY=(cls.tmp / "transfer_key.txt").read_text().strip())
        sample = cls.base / "sample.txt"
        cls.want = sha256(sample)
        # One copy of the file per transfer, so each received file can be told apart by its name.
        cls.files = {}
        for label in ("tcp_alone", "udp_alone", "tcp_main", "tcp_rival_a", "udp_main", "tcp_rival_b"):
            cls.files[label] = cls.tmp / f"{label}.txt"
            shutil.copy(sample, cls.files[label])
        cls.tcp_out, cls.udp_out = cls.tmp / "tcp", cls.tmp / "udp"
        cls.servers = [
            subprocess.Popen([sys.executable, str(cls.program), "tcp-server", "--port", str(TCP_PORT),
                              "--out", str(cls.tcp_out), "--cert", str(cls.tmp / "cert.pem"),
                              "--keyfile", str(cls.tmp / "key.pem")],
                             cwd=cls.base, env=cls.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
            subprocess.Popen([sys.executable, str(cls.program), "udp-server", "--port", str(UDP_PORT),
                              "--out", str(cls.udp_out)],
                             cwd=cls.base, env=cls.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
        time.sleep(1.0)
        cls.results = {}

    @classmethod
    def tearDownClass(cls):
        for s in cls.servers:
            s.terminate()
        for s in cls.servers:
            try:
                s.wait(timeout=5)
            except subprocess.TimeoutExpired:
                s.kill()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def client(self, proto, label, extra=()):
        mode = "tcp-client" if proto == "TCP" else "udp-client"
        cmd = [sys.executable, str(self.program), mode, "--file", str(self.files[label]),
               "--port", str(TCP_PORT if proto == "TCP" else UDP_PORT), *WIFI, *extra]
        if proto == "TCP":
            cmd += ["--cert", str(self.tmp / "cert.pem")]
        else:
            cmd += ["--loss", "1.0"]
        return subprocess.Popen(cmd, cwd=self.base, env=self.env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)

    def finish(self, proc):
        out, err = proc.communicate(timeout=120)
        self.assertEqual(proc.returncode, 0, err)
        return json.loads(out.strip().splitlines()[-1])

    def assert_received(self, proto, label):
        """The server must hold a file named after this transfer whose SHA-256 matches the original."""
        folder = self.tcp_out if proto == "TCP" else self.udp_out
        got = list(folder.glob(f"*{label}.txt"))
        self.assertEqual(len(got), 1, f"{proto} {label}: expected one received file, found {got}")
        self.assertEqual(sha256(got[0]), self.want, f"{proto} {label}: SHA-256 differs")

    def test_01_alone(self):
        for proto, label in (("TCP", "tcp_alone"), ("UDP", "udp_alone")):
            log = self.finish(self.client(proto, label))
            self.assert_received(proto, label)
            self.results[proto + "_alone"] = log["seconds"]

    def test_02_tcp_with_competing_tcp(self):
        main, rival = self.client("TCP", "tcp_main"), self.client("TCP", "tcp_rival_a")
        main_log, rival_log = self.finish(main), self.finish(rival)
        self.assert_received("TCP", "tcp_main"); self.assert_received("TCP", "tcp_rival_a")
        self.results["TCP_with_rival"] = main_log["seconds"]
        self.results["TCP_rival_a"] = rival_log["seconds"]

    def test_03_udp_with_competing_tcp(self):
        main, rival = self.client("UDP", "udp_main"), self.client("TCP", "tcp_rival_b")
        main_log, rival_log = self.finish(main), self.finish(rival)
        self.assert_received("UDP", "udp_main"); self.assert_received("TCP", "tcp_rival_b")
        self.results["UDP_with_rival"] = main_log["seconds"]
        self.results["TCP_rival_b"] = rival_log["seconds"]

    def test_04_main_transfer_not_starved(self):
        r = self.results
        for proto in ("TCP", "UDP"):
            alone, shared = r.get(proto + "_alone"), r.get(proto + "_with_rival")
            self.assertIsNotNone(alone, "run the whole module: test_01 must run first")
            self.assertIsNotNone(shared, "run the whole module: test_02/03 must run first")
            slowdown = shared / alone
            r[proto + "_slowdown"] = round(slowdown, 2)
            self.assertLess(slowdown, MAX_SLOWDOWN, f"{proto} took {slowdown:.1f}x as long with a competing TCP transfer")
        print("\ncompeting-traffic result:", json.dumps(r))


if __name__ == "__main__":
    unittest.main()
