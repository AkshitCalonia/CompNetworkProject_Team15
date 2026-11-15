"""Educational CLI starter: TLS/TCP and authenticated stop-and-wait UDP file transfer.
Local/isolated networks only. Team should review, extend, and test before submission.
"""
import argparse
import hashlib
import json
import os
import socket
import ssl
import struct
import time
from pathlib import Path

CHUNK = 900
HEADER = struct.Struct('!I')

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(65536), b''):
            h.update(block)
    return h.hexdigest()

def recv_exact(sock, n):
    chunks = []
    while n:
        block = sock.recv(n)
        if not block:
            raise EOFError('connection ended during message')
        chunks.append(block)
        n -= len(block)
    return b''.join(chunks)

def send_frame(sock, payload):
    sock.sendall(HEADER.pack(len(payload)) + payload)

def recv_frame(sock):
    size = HEADER.unpack(recv_exact(sock, HEADER.size))[0]
    if size > 2_000_000:
        raise ValueError('oversized frame')
    return recv_exact(sock, size)

def tcp_server(host, port, out, cert, private_key):
    from threading import Thread
    Path(out).mkdir(parents=True, exist_ok=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, private_key)
    def worker(conn):
        try:
            with tls.wrap_socket(conn, server_side=True) as s:
                meta = json.loads(recv_frame(s))
                name = os.path.basename(meta['name'])
                size = int(meta['size'])
                if not name or size < 0 or size > 200_000_000:
                    raise ValueError('invalid file metadata')
                dest = Path(out) / name
                with open(dest, 'wb') as f:
                    remaining = size
                    while remaining:
                        block = recv_frame(s)
                        if not block or len(block) > remaining:
                            raise ValueError('invalid data frame')
                        f.write(block)
                        remaining -= len(block)
                matched = sha256(dest) == meta['sha256']
                send_frame(s, json.dumps({'ok': matched}).encode())
                print(json.dumps({'protocol': 'TCP', 'file': name, 'verified': matched}))
                if not matched:
                    dest.unlink(missing_ok=True)
        except Exception as e:
            print('TCP transfer rejected:', e)
        finally:
            conn.close()
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port)); s.listen(5)
        print('TCP/TLS listening', host, port)
        while True:
            conn, _ = s.accept()
            Thread(target=worker, args=(conn,), daemon=True).start()

def tcp_client(host, port, path, cert):
    path = Path(path)
    ctx = ssl.create_default_context(cafile=cert)
    t0 = time.monotonic()
    with socket.create_connection((host, port), timeout=20) as raw:
        with ctx.wrap_socket(raw, server_hostname='localhost') as s:
            send_frame(s, json.dumps({'name': path.name, 'size': path.stat().st_size,
                                       'sha256': sha256(path)}).encode())
            with path.open('rb') as f:
                for block in iter(lambda: f.read(65536), b''):
                    send_frame(s, block)
            result = json.loads(recv_frame(s))
    print(json.dumps({'protocol': 'TCP', 'verified': result['ok'],
                      'seconds': round(time.monotonic() - t0, 3)}))

def key_bytes():
    raw = os.environ.get('TRANSFER_KEY', '')
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        raise SystemExit('TRANSFER_KEY must be 64 hexadecimal characters')
    if len(key) != 32:
        raise SystemExit('TRANSFER_KEY must be 64 hexadecimal characters')
    return key

def udp_encrypt(aead, seq, plaintext, transfer_id):
    # Each UDP packet has a deterministic unique nonce per transfer session.
    nonce = transfer_id + struct.pack('!I', seq)
    return nonce + aead.encrypt(nonce, plaintext, b'file-transfer-v1')

def udp_decrypt(aead, raw):
    if len(raw) < 28:
        raise ValueError('short packet')
    nonce = raw[:12]
    return nonce, aead.decrypt(nonce, raw[12:], b'file-transfer-v1')

def udp_client(host, port, path):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    aead = AESGCM(key_bytes())
    ack_aead = AESGCM(hashlib.sha256(key_bytes() + b'ACK').digest())
    path = Path(path)
    transfer_id = os.urandom(8)
    meta = json.dumps({'name': path.name, 'size': path.stat().st_size,
                       'sha256': sha256(path)}).encode()
    def records():
        yield b'M' + meta
        with path.open('rb') as f:
            for block in iter(lambda: f.read(CHUNK), b''):
                yield b'D' + block
        yield b'E'
    t0 = time.monotonic(); retransmits = 0; total = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(.4)
        for seq, data in enumerate(records()):
            packet = udp_encrypt(aead, seq, data, transfer_id)
            for attempt in range(30):
                s.sendto(packet, (host, port))
                try:
                    ack, sender = s.recvfrom(4096)
                    if sender[0] != socket.gethostbyname(host) or sender[1] != port:
                        continue
                    nonce, body = udp_decrypt(ack_aead, ack)
                    if nonce[:8] == transfer_id and nonce[8:] == struct.pack('!I', seq) and body == b'A':
                        break
                except (socket.timeout, ValueError):
                    pass
                retransmits += 1
            else:
                raise TimeoutError(f'UDP packet {seq} not acknowledged')
            total += len(data) - 1 if data[:1] == b'D' else 0
    print(json.dumps({'protocol': 'UDP', 'seconds': round(time.monotonic() - t0, 3),
                      'bytes': total, 'retransmits': retransmits,
                      'note': 'Final ACK means server verified file hash'}))

def udp_server(host, port, out):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    aead = AESGCM(key_bytes())
    Path(out).mkdir(parents=True, exist_ok=True)
    sessions = {}  # keyed by client address + random transfer ID
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((host, port)); s.settimeout(2)
        print('UDP/AES-GCM listening', host, port)
        while True:
            try:
                raw, addr = s.recvfrom(4096)
            except socket.timeout:
                now = time.monotonic()

                for sid, state in list(sessions.items()):
                    if now - state['last'] > 30:
                        if not state['done']:
                            state['file'].close()
                            state['path'].unlink(missing_ok=True)
                            print("Incomplete UDP transfer removed")
                        del sessions[sid]

                continue
            try:
                nonce, data = udp_decrypt(aead, raw)
                tid, seq = nonce[:8], struct.unpack('!I', nonce[8:])[0]
                sid = (addr, tid)
                state = sessions.get(sid)
                if state is None:
                    if seq != 0 or not data.startswith(b'M'):
                        continue
                    meta = json.loads(data[1:]); name = os.path.basename(meta['name'])
                    size = int(meta['size'])
                    if not name or size < 0 or size > 200_000_000:
                        continue
                    dest = Path(out) / (tid.hex() + '_' + name)
                    state = {'file': open(dest, 'wb'), 'path': dest, 'meta': meta,
                             'received': 0, 'next': 1, 'last': time.monotonic(), 'done': False}
                    sessions[sid] = state
                elif seq == state['next'] and not state['done']:
                    if data[:1] == b'D':
                        if state['received'] + len(data[1:]) > int(state['meta']['size']):
                            continue
                        state['file'].write(data[1:]); state['received'] += len(data[1:]); state['next'] += 1
                    elif data == b'E':
                        state['file'].close()
                        ok = state['received'] == int(state['meta']['size']) and sha256(state['path']) == state['meta']['sha256']
                        print(json.dumps({'protocol': 'UDP', 'file': str(state['path']), 'verified': ok}))
                        if not ok:
                            state['path'].unlink(missing_ok=True)
                            del sessions[sid]
                            continue
                        state['done'] = True; state['next'] += 1
                elif not (seq == state['next'] - 1):
                    # A packet older than the immediate duplicate is a replay and is rejected.
                    print('replay/out-of-order UDP packet rejected')
                    continue
                state['last'] = time.monotonic()
                # ACK encrypted with the same session+sequence nonce; ACKs use a different
                # direction but share a nonce with data, so separate key derivation is needed.
                # This starter avoids that nonce reuse by using a per-direction key below.
                ack_key = hashlib.sha256(key_bytes() + b'ACK').digest()
                ack = udp_encrypt(AESGCM(ack_key), seq, b'A', tid)
                s.sendto(ack, addr)
            except (ValueError, KeyError, TypeError, UnicodeError) as e:
                print('UDP packet rejected:', e)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('mode', choices=['tcp-server','tcp-client','udp-server','udp-client'])
    ap.add_argument('--host', default='127.0.0.1'); ap.add_argument('--port', type=int, default=8443)
    ap.add_argument('--out', default='received'); ap.add_argument('--file')
    ap.add_argument('--cert', default='cert.pem'); ap.add_argument('--keyfile', default='key.pem')
    a = ap.parse_args()
    if a.mode.endswith('client') and not a.file:
        ap.error('client modes require --file')
    if a.mode == 'tcp-server': tcp_server(a.host, a.port, a.out, a.cert, a.keyfile)
    elif a.mode == 'tcp-client': tcp_client(a.host, a.port, a.file, a.cert)
    elif a.mode == 'udp-server': udp_server(a.host, a.port, a.out)
    else: udp_client(a.host, a.port, a.file)

if __name__ == '__main__': main()
