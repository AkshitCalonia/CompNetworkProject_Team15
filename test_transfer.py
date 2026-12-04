
from datetime import datetime, timedelta, timezone
from pathlib import Path
import ipaddress
import secrets
import os
import subprocess
import sys
import tempfile
import unittest
import shutil
SETUP_LOCAL_SCRIPT = Path(__file__).with_name("setup_local.py")


class TestSecureFileTransfer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = SETUP_LOCAL_SCRIPT.resolve().parent
        
        
        subprocess.run([sys.executable, str(SETUP_LOCAL_SCRIPT)], cwd=cls.base, check=True)

        cls.cert = cls.base / "cert.pem"
        cls.key = cls.base / "key.pem"
        cls.key_file = cls.base / "transfer_key.txt"
        cls.hex_key = cls.key_file.read_text(encoding="utf-8").strip()
        os.environ["TRANSFER_KEY"] = cls.hex_key
        cls.tcp_server = subprocess.Popen([
            sys.executable,
                                str(cls.base),
                                "tcp-server",
                                
                            ],
                            cwd=cls.base,
                            env=os.environ.copy(),
                        )



    def test_setup_runs(self):

        self.assertTrue(self.cert.exists())
        self.assertTrue(self.key.exists())
        self.assertEqual(len(self.hex_key), 64)







    @classmethod
    def tearDownClass(cls):
        for path in (cls.cert, cls.key, cls.key_file):
            path.unlink(missing_ok=True)
        
if __name__ == "__main__":
    unittest.main()