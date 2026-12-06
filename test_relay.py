"""Test for the byte-counting TCP relay in benchmark.py (used to measure TCP overhead without touching transfer.py).

Run:  python -m unittest test_relay -v
"""
import socket
import threading
import unittest

from benchmark import CountingRelay

SERVER_PORT, RELAY_PORT = 8485, 8486


class TestCountingRelay(unittest.TestCase):
    def test_counts_bytes_both_directions_and_passes_data_through(self):
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", SERVER_PORT))
        listener.listen(1)
        received = []

        def server():
            conn, _ = listener.accept()
            with conn:
                data = b""
                while len(data) < 1000:
                    data += conn.recv(4096)
                received.append(data)
                conn.sendall(b"R" * 300)   # reply, then close

        t = threading.Thread(target=server, daemon=True)
        t.start()
        relay = CountingRelay(RELAY_PORT, SERVER_PORT)
        try:
            with socket.create_connection(("127.0.0.1", RELAY_PORT), timeout=5) as c:
                c.sendall(b"C" * 1000)
                reply = b""
                while len(reply) < 300:
                    reply += c.recv(4096)
            relay.wait_idle()
            t.join(5)
            self.assertEqual(received, [b"C" * 1000])    # the server saw exactly what the client sent
            self.assertEqual(reply, b"R" * 300)          # and the client got the server's reply unchanged
            self.assertEqual(relay.bytes, {"c2s": 1000, "s2c": 300})
            self.assertGreaterEqual(relay.chunks, 2)
        finally:
            relay.close()
            listener.close()


if __name__ == "__main__":
    unittest.main()
