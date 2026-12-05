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

    @classmethod
    def tearDownClass(cls):
        for path in (cls.cert, cls.key, cls.key_file):
            path.unlink(missing_ok=True)
        shutil.rmtree(cls.base / "received", ignore_errors=True)


if __name__ == "__main__":
    unittest.main()