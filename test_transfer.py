from pathlib import Path
import json
import time
import os
import subprocess
import sys
import math
import unittest
import shutil

SETUP_LOCAL_SCRIPT = Path(__file__).with_name("setup_local.py")


def get_extra_bytes(protocol, file_path, retransmits=0):
    file_size = file_path.stat().st_size
    chunks = math.ceil(file_size / 900) if file_size > 0 else 0
    total_msgs = chunks + 2

    start_len = len(json.dumps({
        "name": file_path.name,
        "size": file_size,
        "sha256": "0" * 64,}).encode())

    if protocol == "TCP":
        return (total_msgs * 9) + start_len + (total_msgs * 9)
    else:
        overhead = (total_msgs * 29) + start_len + (total_msgs * 29)
        avg_pkt = (file_size + overhead) / total_msgs
        return round(overhead + (retransmits * avg_pkt))


class TestSecureFileTransfer(unittest.TestCase):
    results = []
    three_interrupt = []
    two_tcp = []

    @classmethod
    def setUpClass(cls):
        cls.base = SETUP_LOCAL_SCRIPT.resolve().parent

        # Creating the Cert and Key and Transfer Key
        subprocess.run([sys.executable, str(SETUP_LOCAL_SCRIPT)], cwd=cls.base, check=True)
        cls.sample_file = cls.base / "sample.txt"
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

    def test_01_setup_runs(self):
        self.assertTrue(self.cert.exists())
        self.assertTrue(self.key.exists())
        self.assertEqual(len(self.hex_key), 64)

    def run_transfer_once(self, mode, protocol, condition="default", speed=0, delay=0, loss=0, interrupt=0):
        cmd = [
            sys.executable,
            str(self.program_path),
            mode,
            "--file",
            str(self.sample_file),]
        if speed > 0:
            cmd.extend(["--speed", str(speed)])
        if delay > 0:
            cmd.extend(["--delay", str(delay)])
        if loss > 0:
            cmd.extend(["--loss", str(loss)])
        if interrupt > 0:
            cmd.extend(["--interrupt", str(interrupt)])

        out = subprocess.run(
            cmd,
            cwd=self.base,
            env=os.environ.copy(),
            capture_output=True,
            text=True,
            check=True,)

        log = json.loads(out.stdout.strip().splitlines()[-1])
        run_time = log["seconds"]
        file_size = self.sample_file.stat().st_size
        rate_mbps = round((file_size * 8) / (max(run_time, 0.001) * 1_000_000), 3)
        extra = get_extra_bytes(log["protocol"], self.sample_file, log.get("retransmits", 0))

        base_key = f"{protocol.lower()}_base"
        if condition == "default" and not hasattr(self.__class__, base_key):
            setattr(self.__class__, base_key, run_time)
        base_time = getattr(self.__class__, base_key, run_time)
        rec_time = round(max(run_time - base_time, 0.0), 3)

        self.assertEqual(log["protocol"], protocol)
        if "verified" in log:
            self.assertTrue(log["verified"])
        self.assertIn("seconds", log)

        files = sorted(
            (self.base / "received").glob(f"*_{self.sample_file.name}"),
            key=lambda p: p.stat().st_mtime,)
        self.assertTrue(files, "No received file found")
        self.assertEqual(files[-1].read_bytes(), self.sample_file.read_bytes())

        if interrupt > 0:
            self.three_interrupt.append({
                "protocol": log["protocol"],
                "seconds": run_time,
                "data_rate_mbps": rate_mbps,
                "extra_traffic": extra,
                "recovery_time": rec_time,})
        else:
            self.results.append({
                "network condition": condition,
                "protocol": log["protocol"],
                "seconds": run_time,
                "data_rate_mbps": rate_mbps,
                "extra_traffic": extra,
                "recovery_time": rec_time,})

    def test_02_tcp_transfer(self):
        net_conditions = [
            ("default", 0, 0),
            ("Fast stable link", 100, 2),
            ("WiFi like link", 30, 15),
            ("Cellular like link", 10, 60),]

        tcp_server = subprocess.Popen(
            [sys.executable, str(self.program_path), "tcp-server"],
            cwd=self.base,
            env=os.environ.copy(),)
        time.sleep(0.3)
        try:
            for condition, speed, delay in net_conditions:
                self.run_transfer_once(
                    "tcp-client",
                    "TCP",
                    condition=condition,
                    speed=speed,
                    delay=delay,)
        finally:
            self.stop_server(tcp_server)

    def test_03_udp_transfer(self):
        net_conditions = [
            ("default", 0, 0, 0),
            ("Fast stable link", 100, 2, 0.1),
            ("WiFi like link", 30, 15, 1.0),
            ("Cellular like link", 10, 60, 1.5),]

        udp_server = subprocess.Popen(
            [sys.executable, str(self.program_path), "udp-server"],
            cwd=self.base,
            env=os.environ.copy(),)
        time.sleep(0.3)
        try:
            for condition, speed, delay, loss in net_conditions:
                self.run_transfer_once(
                    "udp-client",
                    "UDP",
                    condition=condition,
                    speed=speed,
                    delay=delay,
                    loss=loss,)
            self.run_transfer_once(
                "udp-client",
                "UDP",
                condition="3s Interruption",
                speed=0,
                delay=0,
                loss=0,
                interrupt=3,)
        finally:
            self.stop_server(udp_server)
            print(f"\n{'Network Condition':<20} | {'Protocol':<8} | {'Time (s)':<8} | {'Rate (Mbps)':<11} | {'Extra Traffic':<14} | {'Recovery (s)':<12}")
            for row in self.results:
                print(
                    f"{row['network condition']:<20} | "
                    f"{row['protocol']:<8} | "
                    f"{row['seconds']:<8.3f} | "
                    f"{row['data_rate_mbps']:<11.3f} | "
                    f"{row['extra_traffic']:<14} | "
                    f"{row['recovery_time']:<12.3f}")
            print("\n\n\n\n\n3s Interruption:", self.three_interrupt, "\n\n\n")

    def test_04_tcp_fairness(self):
        speed = 30
        delay = 15
        file_size = self.sample_file.stat().st_size

        tcp_server = subprocess.Popen(
            [sys.executable, str(self.program_path), "tcp-server"],
            cwd=self.base,
            env=os.environ.copy(),)
        time.sleep(0.3)

        cmd = [
            sys.executable,
            str(self.program_path),
            "tcp-client",
            "--file",
            str(self.sample_file),
            "--speed",
            str(speed),
            "--delay",
            str(delay),]

        try:
            tcp_client1 = subprocess.Popen(
                cmd,
                cwd=self.base,
                env=os.environ.copy(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,)
            tcp_client2 = subprocess.Popen(
                cmd,
                cwd=self.base,
                env=os.environ.copy(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,)

            out1, err1 = tcp_client1.communicate(timeout=30)
            out2, err2 = tcp_client2.communicate(timeout=30)

            self.assertEqual(tcp_client1.returncode, 0, f"Client 1 failed: {err1}")
            self.assertEqual(tcp_client2.returncode, 0, f"Client 2 failed: {err2}")

            log1 = json.loads(out1.strip().splitlines()[-1])
            log2 = json.loads(out2.strip().splitlines()[-1])

            self.assertTrue(log1["verified"])
            self.assertTrue(log2["verified"])
            rate1 = round((file_size * 8) / (max(log1["seconds"], 0.001) * 1_000_000), 3)
            rate2 = round((file_size * 8) / (max(log2["seconds"], 0.001) * 1_000_000), 3)

            fair_score = round(((rate1 + rate2) ** 2) / (2 * (rate1 ** 2 + rate2 ** 2)), 4)
            for i, (log, rate) in enumerate([(log1, rate1), (log2, rate2)], start=1):
                self.two_tcp.append({
                    "stream": f"TCP-{i}",
                    "seconds": log["seconds"],
                    "data_rate_mbps": rate,
                    "extra_traffic": get_extra_bytes("TCP", self.sample_file),
                    "fairness": fair_score,})

            files = sorted((self.base / "received").glob(f"*_{self.sample_file.name}"), key=lambda p: p.stat().st_mtime)
            self.assertGreaterEqual(len(files), 2)
            self.assertEqual(files[-1].read_bytes(), self.sample_file.read_bytes())
            self.assertEqual(files[-2].read_bytes(), self.sample_file.read_bytes())
        finally:
            self.stop_server(tcp_server)
            print("\n\nSimultaneously Two Transfer TCP Fairness:", self.two_tcp)

    @classmethod
    def tearDownClass(cls):
        for path in (cls.cert, cls.key, cls.key_file):
            path.unlink(missing_ok=True)
        shutil.rmtree(cls.base / "received", ignore_errors=True)


if __name__ == "__main__":
    unittest.main()