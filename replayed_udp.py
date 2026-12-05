from pathlib import Path
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import time
import unittest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SETUP_LOCAL_SCRIPT = Path(__file__).with_name("setup_local.py")


class TestUDPReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = SETUP_LOCAL_SCRIPT.resolve().parent

        # Creating the Cert and Key and Transfer Key
        subprocess.run([sys.executable, str(SETUP_LOCAL_SCRIPT)], cwd=cls.base, check=True)
        cls.cert = cls.base / "cert.pem"
        cls.key = cls.base / "key.pem"
        cls.key_file = cls.base / "transfer_key.txt"
        cls.hex_key = cls.key_file.read_text(encoding="utf-8").strip()
        os.environ["TRANSFER_KEY"] = cls.hex_key
        cls.program_path = cls.base / "transfer.py"

    def stop_server(self, server_proc):
        if server_proc and server_proc.poll() is None:
            server_proc.terminate()
            server_proc.wait(timeout=5)

    def encrypt_pkt(self, tid, seq, body):
        aead = AESGCM(bytes.fromhex(self.hex_key))
        nonce = tid + struct.pack("!I", seq)
        return nonce + aead.encrypt(nonce, body, b"file-transfer-v1")

    def test_01_setup_runs(self):
        self.assertTrue(self.cert.exists())
        self.assertTrue(self.key.exists())
        self.assertEqual(len(self.hex_key), 64)

    def test_02_udp_replay(self):
        udp_server = subprocess.Popen(
            [sys.executable, "-u", str(self.program_path), "udp-server"],
            cwd=self.base,
            env=os.environ.copy(),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,)
        time.sleep(0.3)

        tid = os.urandom(8)
        data = b"replay check"
        meta = json.dumps({
            "name": "replay.txt",
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),}).encode()

        pkt0 = self.encrypt_pkt(tid, 0, b"M" + meta)
        pkt1 = self.encrypt_pkt(tid, 1, b"D" + data)
        pkt2 = self.encrypt_pkt(tid, 2, b"E")

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.5)
                addr = ("127.0.0.1", 8443)

                s.sendto(pkt0, addr)
                s.recvfrom(4096)

                s.sendto(pkt1, addr)
                s.recvfrom(4096)

                #sending old packet again
                s.sendto(pkt0, addr)
                with self.assertRaises(socket.timeout):
                    s.recvfrom(4096)
                s.sendto(pkt0, addr)
                with self.assertRaises(socket.timeout):
                    s.recvfrom(4096)

                s.sendto(pkt2, addr)
                s.recvfrom(4096)
        finally:
            self.stop_server(udp_server)
            out = udp_server.stdout.read() if udp_server.stdout else ""
            if udp_server.stdout:
                udp_server.stdout.close()

            for line in out.splitlines():
                if "replay" in line.lower():
                    print(line)

            self.assertIn("Replayed Packet Detected!", out)

    def start_server(self, port):
        proc = subprocess.Popen(
            [sys.executable, "-u", str(self.program_path), "udp-server", "--port", str(port)],
            cwd=self.base,
            env=os.environ.copy(),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,)
        time.sleep(0.3)
        return proc

    def finish_server(self, proc):
        self.stop_server(proc)
        out = proc.stdout.read() if proc.stdout else ""
        if proc.stdout:
            proc.stdout.close()
        return out

    def start_packet(self, tid, data):
        meta = json.dumps({
            "name": "t.txt",
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),}).encode()
        return self.encrypt_pkt(tid, 0, b"M" + meta)

    def test_03_udp_modified_packet(self):
        port = 8451
        udp_server = self.start_server(port)
        tid = os.urandom(8)
        data = b"tamper check"
        pkt0 = self.start_packet(tid, data)
        pkt1 = self.encrypt_pkt(tid, 1, b"D" + data)
        pkt2 = self.encrypt_pkt(tid, 2, b"E")

        def flip(pkt, index):
            b = bytearray(pkt)
            b[index] ^= 0xFF
            return bytes(b)

        out = ""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.5)
                addr = ("127.0.0.1", port)

                # Modified auth tag, modified ciphertext, modified nonce, truncated packet:
                # the server must drop each one silently (no ACK) and keep running.
                for bad in (flip(pkt0, len(pkt0) - 1), flip(pkt0, 14), flip(pkt0, 3), pkt0[:20]):
                    s.sendto(bad, addr)
                    with self.assertRaises(socket.timeout):
                        s.recvfrom(4096)
                self.assertIsNone(udp_server.poll(), "server crashed on a modified packet")

                # The real transfer still works afterwards.
                for pkt in (pkt0, pkt1, pkt2):
                    s.sendto(pkt, addr)
                    s.recvfrom(4096)
        finally:
            alive = udp_server.poll() is None
            out = self.finish_server(udp_server)

        self.assertTrue(alive, f"server died:\n{out}")
        self.assertIn("authentication failed", out)
        self.assertIn('"verified": true', out)

    def test_04_udp_session_cap(self):
        port = 8452
        udp_server = self.start_server(port)
        ack_aead = AESGCM(hashlib.sha256(bytes.fromhex(self.hex_key) + b"ACK").digest())
        out = ""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(1.0)
                addr = ("127.0.0.1", port)
                for _ in range(64):
                    s.sendto(self.start_packet(os.urandom(8), b"x"), addr)
                    s.recvfrom(4096)

                # Session 65 must be refused with an authenticated error, not accepted.
                s.sendto(self.start_packet(os.urandom(8), b"x"), addr)
                reply, _ = s.recvfrom(4096)
                body = ack_aead.decrypt(reply[:12], reply[12:], b"file-transfer-v1")
                self.assertTrue(body.startswith(b"X"))
                self.assertIn(b"too many", body)
        finally:
            alive = udp_server.poll() is None
            out = self.finish_server(udp_server)
        self.assertTrue(alive, f"server died:\n{out}")

    @classmethod
    def tearDownClass(cls):
        for path in (cls.cert, cls.key, cls.key_file):
            path.unlink(missing_ok=True)
        shutil.rmtree(cls.base / "received", ignore_errors=True)


if __name__ == "__main__":
    unittest.main()