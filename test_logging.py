"""Structured log and measured-traffic tests for the UDP client and server (`--log FILE`, JSON lines).

Run:  python -m unittest test_logging -v
"""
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
IP_UDP_HEADER = 28


def read_log(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()]


class TestUDPLogging(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = Path(__file__).resolve().parent
        cls.program = cls.base / "transfer.py"
        cls.sample = cls.base / "sample.txt"
        cls.size = cls.sample.stat().st_size
        cls.env = dict(os.environ, TRANSFER_KEY=secrets.token_hex(32))
        cls.port = 8491

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="logging_test_"))
        self.server_log, self.client_log = self.tmp / "server.jsonl", self.tmp / "client.jsonl"
        self.server = subprocess.Popen(
            [sys.executable, "-u", str(self.program), "udp-server", "--port", str(self.port),
             "--out", str(self.tmp / "out"), "--log", str(self.server_log)],
            cwd=self.base, env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)

    def tearDown(self):
        self.server.terminate()
        self.server.wait(timeout=5)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def client(self, *extra):
        proc = subprocess.run(
            [sys.executable, str(self.program), "udp-client", "--port", str(self.port), "--file", str(self.sample),
             "--log", str(self.client_log), *extra],
            cwd=self.base, env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout.strip().splitlines()[-1])

    def test_01_clean_transfer_log_and_traffic_counts(self):
        result = self.client()
        events = [e["event"] for e in read_log(self.client_log)]
        self.assertEqual(events[0], "start")
        self.assertEqual(events[-1], "done")
        server_events = read_log(self.server_log)
        self.assertEqual([e["event"] for e in server_events], ["session_start", "session_end"])
        self.assertTrue(server_events[-1]["verified"])
        # Clean loopback: every record is sent once and ACKed once (START + data chunks + END).
        records = math.ceil(self.size / CHUNK) + 2
        self.assertEqual(result["packets_sent"], records)
        self.assertEqual(result["acks_received"], records)
        self.assertEqual(result["packets_dropped_sim"], 0)
        # Each datagram on the wire = UDP payload + 28 bytes of IPv4/UDP header; overhead = everything but the file.
        wire = result["bytes_sent"] + result["bytes_received"] + IP_UDP_HEADER * (result["packets_sent"] + result["acks_received"])
        self.assertEqual(result["wire_bytes"], wire)
        self.assertEqual(result["overhead_bytes"], wire - self.size)
        self.assertGreater(result["overhead_bytes"], 0)

    def test_02_retransmits_are_logged_and_counted(self):
        result = self.client("--loss", "10")
        retransmits = [e for e in read_log(self.client_log) if e["event"] == "retransmit"]
        self.assertEqual(len(retransmits), result["retransmits"])
        self.assertGreater(len(retransmits), 0, "10 % loss over 200+ packets should drop at least one")
        self.assertTrue(all(e["reason"] == "simulated_loss" for e in retransmits))
        self.assertEqual(result["packets_dropped_sim"], len(retransmits))

    def test_03_server_logs_replay_and_modified_packets(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        import socket
        import struct
        key = bytes.fromhex(self.env["TRANSFER_KEY"])
        aead = AESGCM(key)
        tid = os.urandom(8)

        def packet(seq, body, tamper=False):
            nonce = tid + struct.pack("!I", seq)
            raw = bytearray(nonce + aead.encrypt(nonce, body, b"file-transfer-v1"))
            if tamper:
                raw[-1] ^= 1
            return bytes(raw)

        start = b"M" + json.dumps({"name": "x.txt", "size": 4, "sha256": "0" * 64}).encode()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1)
            dest = ("127.0.0.1", self.port)
            s.sendto(packet(0, start), dest); s.recvfrom(4096)
            s.sendto(packet(1, b"Dabcd"), dest); s.recvfrom(4096)
            s.sendto(packet(1, b"Dabcd", tamper=True), dest)   # modified in transit: authentication fails
            s.sendto(packet(0, start), dest)                   # old packet again: replay
            time.sleep(0.5)
        events = {e["event"] for e in read_log(self.server_log)}
        self.assertIn("packet_rejected", events)
        self.assertIn("replay_rejected", events)


if __name__ == "__main__":
    unittest.main()
