"""Educational CLI starter: TLS/TCP and authenticated stop-and-wait UDP file transfer.
Local/isolated networks only. Team should review, extend, and test before submission.
"""
import random
import argparse
import hashlib
import json
import os
import socket
import ssl
import struct
import time
from pathlib import Path
from cryptography.exceptions import InvalidTag
CHUNK = 900
MAX_UDP_SESSIONS = 64      # cap on simultaneous UDP transfers (bounds server memory and open files)
UDP_SESSION_TIMEOUT = 30   # seconds of silence before a UDP session is dropped
IP_UDP_HEADER = 28         # IPv4 (20) + UDP (8) bytes added to every datagram on the wire
HEADER = struct.Struct('!I')
LOG_PATH = None            # set by --log; when None, log_event() does nothing

def log_event(role, event, **fields):
    """Append one JSON line to the --log file (UDP only). Never put keys, paths or file contents in fields."""
    if not LOG_PATH:
        return
    line = {'time': time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime()) + f'.{int(time.time() * 1000) % 1000:03d}Z',
            'protocol': 'UDP', 'role': role, 'event': event, **fields}
    with open(LOG_PATH, 'a', encoding='utf-8') as f:
        f.write(json.dumps(line) + '\n')

# Protocol Messages for both TCP/TLS/UDP
MSG_START = b'M'
MSG_DATA  = b'D'
MSG_END   = b'E'
MSG_ACK   = b'A'
MSG_ERROR = b'X'
def records(path, resume=False):
    path = Path(path)
    info = {'name': path.name, 'size': path.stat().st_size, 'sha256': sha256(path)}
    if resume:
        info['resume'] = True   # ask the server to keep/continue a partial copy of this file
    meta = json.dumps(info).encode()
    yield MSG_START + meta
    with path.open('rb') as f:
        for block in iter(lambda: f.read(CHUNK), b''):
            yield MSG_DATA + block
    yield MSG_END


    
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
    def unpack_tcp(frame):
        if len(frame) < HEADER.size:
            raise ValueError('short TCP frame')
        return HEADER.unpack(frame[:HEADER.size])[0], frame[HEADER.size:]
    
    def worker(conn):
        dest = None
        expected_seq = 0
        try:
            with tls.wrap_socket(conn, server_side=True) as s:
                seq, start = unpack_tcp(recv_frame(s))
                if seq != expected_seq or not start.startswith(MSG_START):
                    send_frame(s, HEADER.pack(seq) + MSG_ERROR + b'expected START message at seq 0')
                    raise ValueError('expected START message at seq 0')
                meta = json.loads(start[1:])
                name = os.path.basename(meta['name'])
                size = int(meta['size'])
                if not name or size < 0 or size > 200_000_000:
                    send_frame(s, HEADER.pack(seq) + MSG_ERROR + b'invalid file metadata')
                    raise ValueError('invalid file metadata')

                dest = Path(out) / f"{os.urandom(8).hex()}_{name}"
                send_frame(s, HEADER.pack(seq) + MSG_ACK)
                expected_seq += 1
                with open(dest, 'wb') as f:
                    remaining = size
                    while remaining:
                        seq, frame = unpack_tcp(recv_frame(s))
                        if seq != expected_seq:
                            send_frame(s, HEADER.pack(seq) + MSG_ERROR + b'out-of-order or replayed TCP frame')
                            raise ValueError('out-of-order or replayed TCP frame')
                        if not frame.startswith(MSG_DATA):
                            send_frame(s, HEADER.pack(seq) + MSG_ERROR + b'expected DATA frame')
                            raise ValueError('expected DATA frame')
                        block = frame[1:]
                        if not block or len(block) > remaining:
                            send_frame(s, HEADER.pack(seq) + MSG_ERROR + b'invalid data frame')
                            raise ValueError('invalid data frame')
                        f.write(block)
                        remaining -= len(block)
                        send_frame(s, HEADER.pack(seq) + MSG_ACK)
                        expected_seq += 1
                    
                seq, end_frame = unpack_tcp(recv_frame(s))
                if seq != expected_seq or end_frame != MSG_END:
                    send_frame(s, HEADER.pack(seq) + MSG_ERROR + b'expected END message')
                    raise ValueError('expected END message')
                
                matched = sha256(dest) == meta['sha256']
                if not matched:
                    dest.unlink(missing_ok=True)
                    send_frame(s, HEADER.pack(seq) + MSG_ERROR + b'sha256 mismatch')
                else:
                    send_frame(s, HEADER.pack(seq) + MSG_ACK)
                print(json.dumps({'protocol': 'TCP', 'file': name, 'verified': matched}))
        except Exception as e:
            if dest and dest.exists():
                dest.unlink(missing_ok=True)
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



def tcp_client(host, port, path, cert, delay=0.0, speed=0.0,interrupt=0.0):
    path = Path(path)
    ctx = ssl.create_default_context(cafile=cert)
    t0 = time.monotonic()
    total = 0
    with socket.create_connection((host, port), timeout=20) as raw:
        with ctx.wrap_socket(raw, server_hostname='localhost') as s:
            for seq, rec in enumerate(records(path)):
                frame = HEADER.pack(seq) + rec

                # 1. Simulate link propagation delay (ms -> seconds)
                if delay > 0:
                    time.sleep(delay / 1000.0)

                # 2. Simulate bandwidth serialization time (Mbps)
                if speed > 0:
                    tx_seconds = (len(frame) * 8) / (speed * 1_000_000)
                    time.sleep(tx_seconds)

                send_frame(s, frame)
                raw_reply = recv_frame(s)
                if len(raw_reply) < HEADER.size:
                    raise RuntimeError('short TCP reply')
                ack_seq = HEADER.unpack(raw_reply[:HEADER.size])[0]
                reply = raw_reply[HEADER.size:]
                if reply.startswith(MSG_ERROR):
                    raise RuntimeError('TCP Server Error: ' + reply[1:].decode(errors='replace'))
                if ack_seq != seq or reply != MSG_ACK:
                    raise RuntimeError(f'TCP packet {seq} not acknowledged properly')
                total += len(rec) - 1 if rec[:1] == MSG_DATA else 0
    print(json.dumps({'protocol': 'TCP', 'verified': True, 'seconds': round(time.monotonic() - t0, 3)}))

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
    try:
        return nonce, aead.decrypt(nonce, raw[12:], b'file-transfer-v1')
    except InvalidTag:
        # Tampered, corrupted or wrong-key packet: callers already drop ValueError.
        raise ValueError('authentication failed (modified or forged packet)')

def udp_client(host, port, path, delay=0.0, speed=0.0, loss=0.0, interrupt=0.0,
               resume=False, abort_after=0):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    aead = AESGCM(key_bytes())
    ack_aead = AESGCM(hashlib.sha256(key_bytes() + b'ACK').digest())
    path = Path(path)
    transfer_id = os.urandom(8)   # fresh per attempt, so a resumed run never reuses an AES-GCM nonce
    recs = list(records(path, resume=resume))
    size = path.stat().st_size
    mid = len(recs) // 2

    t0 = time.monotonic(); retransmits = 0; total = 0; resumed_from = 0; sent_chunks = 0
    # Measured traffic (UDP payload bytes + 28 bytes of IPv4/UDP header per datagram). A packet dropped by the
    # simulated link still left the sender, so it is counted as sent but not as received.
    wire = {'packets_sent': 0, 'bytes_sent': 0, 'packets_dropped_sim': 0, 'dropped_bytes_sim': 0,
            'acks_received': 0, 'bytes_received': 0}

    def traffic():
        datagrams = wire['packets_sent'] + wire['packets_dropped_sim'] + wire['acks_received']
        wire_bytes = (wire['bytes_sent'] + wire['dropped_bytes_sim'] + wire['bytes_received']
                      + IP_UDP_HEADER * datagrams)
        return {'wire_bytes': wire_bytes, 'overhead_bytes': wire_bytes - total, **wire}
    log_event('client', 'start', file=path.name, size=size, resume=resume, delay_ms=delay, speed_mbps=speed,
              loss_pct=loss, interrupt_s=interrupt, transfer_id=transfer_id.hex())
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(.4)

        def deliver(seq, data):
            """Stop-and-wait: send one record until its ACK arrives; return the ACK's extra bytes."""
            nonlocal retransmits
            packet = udp_encrypt(aead, seq, data, transfer_id)
            reason = 'timeout'
            for attempt in range(30):
                if loss > 0 and random.random() < (loss / 100.0):
                    time.sleep(0.4)
                    retransmits += 1
                    wire['packets_dropped_sim'] += 1; wire['dropped_bytes_sim'] += len(packet)
                    log_event('client', 'retransmit', seq=seq, attempt=attempt + 1, reason='simulated_loss')
                    continue
                if delay > 0:
                    time.sleep(delay / 1000.0)
                if speed > 0:
                    tx_seconds = (len(packet) * 8) / (speed * 1_000_000)
                    time.sleep(tx_seconds)

                s.sendto(packet, (host, port))
                wire['packets_sent'] += 1; wire['bytes_sent'] += len(packet)
                try:
                    ack, sender = s.recvfrom(4096)
                    wire['acks_received'] += 1; wire['bytes_received'] += len(ack)
                    if sender[0] != socket.gethostbyname(host) or sender[1] != port:
                        reason = 'ack_from_wrong_sender'
                        continue
                    nonce, body = udp_decrypt(ack_aead, ack)
                    if nonce[:8] == transfer_id and nonce[8:] == struct.pack('!I', seq):
                      if body.startswith(MSG_ACK):
                          return body[1:]
                      if body.startswith(MSG_ERROR):
                          log_event('client', 'server_error', seq=seq, message=body[1:].decode(errors='replace'))
                          raise RuntimeError('UDP server error: ' + body[1:].decode(errors='replace'))
                    reason = 'unexpected_ack'
                except socket.timeout:
                    reason = 'timeout'
                except ValueError:
                    reason = 'bad_ack'
                retransmits += 1
                log_event('client', 'retransmit', seq=seq, attempt=attempt + 1, reason=reason)
            log_event('client', 'failed', seq=seq, reason='no ACK after 30 attempts')
            raise TimeoutError(f'UDP packet {seq} not acknowledged')

        # START's ACK carries how many bytes of this file the server already holds (0 if none).
        extra = deliver(0, recs[0])
        if len(extra) == 8:
            resumed_from = struct.unpack('!Q', extra)[0]
        if resumed_from > size or (resumed_from % CHUNK and resumed_from != size):
            raise RuntimeError(f'server offered an invalid resume offset: {resumed_from}')
        skip = -(-resumed_from // CHUNK)   # whole chunks the server already has
        if resumed_from:
            log_event('client', 'resume_offset', from_byte=resumed_from, skipped_chunks=skip)

        for seq in range(1 + skip, len(recs)):
            data = recs[seq]
            if interrupt > 0 and seq == mid:
                log_event('client', 'interruption', seq=seq, seconds=interrupt)
                time.sleep(interrupt)
            deliver(seq, data)
            if data[:1] == MSG_DATA:
                total += len(data) - 1
                sent_chunks += 1
                if abort_after and sent_chunks >= abort_after:
                    # Test hook: stop mid-transfer, like a dropped connection or killed client.
                    log_event('client', 'aborted', bytes=total, retransmits=retransmits)
                    print(json.dumps({'protocol': 'UDP', 'aborted': True, 'resumed_from': resumed_from,
                                      'bytes': total, 'retransmits': retransmits}))
                    raise SystemExit(3)
    seconds = round(time.monotonic() - t0, 3)
    log_event('client', 'done', seconds=seconds, bytes=total, retransmits=retransmits, **traffic())
    print(json.dumps({'protocol': 'UDP', 'seconds': seconds,
                      'bytes': total, 'retransmits': retransmits, 'resumed_from': resumed_from,
                      **traffic(),
                      'note': 'Final ACK means server verified file hash'}))

def udp_server(host, port, out):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    aead = AESGCM(key_bytes())
    ack_aead = AESGCM(hashlib.sha256(key_bytes() + b'ACK').digest())
    def send_udp_error(seq, tid, addr, reason):
      log_event('server', 'error_sent', seq=seq, reason=reason)
      err_pkt = udp_encrypt(ack_aead, seq, MSG_ERROR + reason.encode(), tid)
      s.sendto(err_pkt, addr)
    Path(out).mkdir(parents=True, exist_ok=True)
    sessions = {}  # keyed by client address + random transfer ID
    def reap_sessions():
        now = time.monotonic()
        for sid, state in list(sessions.items()):
            if now - state['last'] > UDP_SESSION_TIMEOUT:
                if not state['done']:
                    state['file'].close()
                    if state['key']:
                        print("Incomplete UDP transfer paused (partial file kept for resume)")
                        log_event('server', 'session_paused', file=state['meta']['name'], received=state['received'])
                    else:
                        state['path'].unlink(missing_ok=True)
                        print("Incomplete UDP transfer removed")
                        log_event('server', 'session_removed', file=state['meta']['name'], received=state['received'])
                del sessions[sid]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((host, port)); s.settimeout(2)
        print('UDP/AES-GCM listening', host, port)
        last_reap = time.monotonic()
        while True:
            # Sweep on a timer too, not only when idle, so a busy server still frees stale sessions.
            if time.monotonic() - last_reap > 2:
                reap_sessions(); last_reap = time.monotonic()
            try:
                raw, addr = s.recvfrom(4096)
            except socket.timeout:
                reap_sessions(); last_reap = time.monotonic()
                continue
            try:
                nonce, data = udp_decrypt(aead, raw)
                tid, seq = nonce[:8], struct.unpack('!I', nonce[8:])[0]
                sid = (addr, tid)
                state = sessions.get(sid)
                if state is None:
                    if seq != 0 or not data.startswith(MSG_START):
                      send_udp_error(seq, tid, addr, 'expected START packet at seq 0')
                      continue
                    meta = json.loads(data[1:])
                    name = os.path.basename(meta['name']); size = int(meta['size'])
                    if not name or size < 0 or size > 200_000_000:
                      send_udp_error(seq, tid, addr, 'invalid file metadata')
                      continue
                    if len(sessions) >= MAX_UDP_SESSIONS:
                      send_udp_error(seq, tid, addr, 'server busy: too many active transfers')
                      continue
                    final = Path(out) / (tid.hex() + '_' + name)
                    key, offset = None, 0
                    if meta.get('resume'):
                        # Same name+size+hash => same partial file, whichever attempt wrote it.
                        key = hashlib.sha256(f"{name}|{size}|{meta['sha256']}".encode()).hexdigest()[:16]
                        dest = Path(out) / f"{key}_{name}.part"
                        # A new START for this file replaces any stale session still holding the partial.
                        for old_sid, old in list(sessions.items()):
                            if old['key'] == key and not old['done']:
                                old['file'].close(); del sessions[old_sid]
                        offset = dest.stat().st_size if dest.exists() else 0
                        if offset > size:
                            dest.unlink(); offset = 0
                        elif offset < size:
                            offset -= offset % CHUNK   # drop any torn trailing chunk
                        f = open(dest, 'r+b' if dest.exists() else 'wb')
                        f.seek(offset); f.truncate()
                    else:
                        dest = final
                        f = open(dest, 'wb')
                    state = {'file': f, 'path': dest, 'final': final, 'key': key, 'meta': meta,
                             'received': offset, 'next': 1 + -(-offset // CHUNK), 'got_data': False,
                             'last': time.monotonic(), 'done': False}
                    sessions[sid] = state
                    log_event('server', 'session_start', file=name, size=size, resume=bool(key), offset=offset,
                              transfer_id=tid.hex(), active_sessions=len(sessions))
                    if offset:
                        print(json.dumps({'protocol': 'UDP', 'resuming': name, 'from_byte': offset}))
                elif seq == state['next'] and not state['done']:
                  if data.startswith(MSG_DATA):
                      if state['received'] + len(data[1:]) > int(state['meta']['size']):
                          send_udp_error(seq, tid, addr, 'file size exceeded')
                          state['file'].close(); state['path'].unlink(missing_ok=True); del sessions[sid]; continue
                      state['file'].write(data[1:]); state['received'] += len(data[1:]); state['next'] += 1
                      state['file'].flush()   # on disk before we ACK, so a crash can't lose "received" data
                      state['got_data'] = True
                  elif data == MSG_END:
                      state['file'].close()
                      ok = state['received'] == int(state['meta']['size']) and sha256(state['path']) == state['meta']['sha256']
                      if ok and state['key']:
                          os.replace(state['path'], state['final'])   # partial -> finished file
                          state['path'] = state['final']
                      print(json.dumps({'protocol': 'UDP', 'file': str(state['path']), 'verified': ok}))
                      log_event('server', 'session_end', file=state['meta']['name'], verified=ok,
                                received=state['received'], transfer_id=tid.hex())
                      if not ok:
                          send_udp_error(seq, tid, addr, 'Hash(sha256) mismatch')
                          state['path'].unlink(missing_ok=True); del sessions[sid]; continue
                      state['done'] = True; state['next'] += 1
                  else:
                      send_udp_error(seq, tid, addr, 'unknown message type')
                      continue
                elif seq == 0 and data.startswith(MSG_START) and not state['got_data']:
                    log_event('server', 'duplicate_start', transfer_id=tid.hex())   # our ACK was lost: re-send the offset
                elif not (seq == state['next'] - 1):
                    # A packet older than the immediate duplicate is a replay and is rejected.
                    print('Replayed Packet Detected! (replay/out-of-order UDP packet rejected)')
                    log_event('server', 'replay_rejected', seq=seq, expected=state['next'], transfer_id=tid.hex())
                    continue
                state['last'] = time.monotonic()
                # ACK encrypted with the same session+sequence nonce; ACKs use a different
                # direction but share a nonce with data, so separate key derivation is needed.
                # This starter avoids that nonce reuse by using a per-direction key below.
                # The ACK for START also tells the client how many bytes we already hold.
                body = MSG_ACK + struct.pack('!Q', state['received']) if seq == 0 else MSG_ACK
                ack = udp_encrypt(ack_aead, seq, body, tid)
                s.sendto(ack, addr)
            except (ValueError, KeyError, TypeError, UnicodeError, OSError) as e:
                print('UDP packet rejected:', e)
                log_event('server', 'packet_rejected', reason=str(e), from_ip=addr[0])

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('mode', choices=['tcp-server','tcp-client','udp-server','udp-client'])
    ap.add_argument('--host', default='127.0.0.1'); ap.add_argument('--port', type=int, default=8443)
    ap.add_argument('--out', default='received'); ap.add_argument('--file')
    ap.add_argument('--cert', default='cert.pem'); ap.add_argument('--keyfile', default='key.pem')
    ap.add_argument('--delay', type=float, default=0.0)
    ap.add_argument('--speed', type=float, default=0.0)
    ap.add_argument('--loss', type=float, default=0.0)
    ap.add_argument('--interrupt', type=float, default=0.0)
    ap.add_argument('--resume', action='store_true',
                    help='udp-client: keep/continue a partial copy on the server; rerun the same command after a failure')
    ap.add_argument('--log', metavar='FILE', help='udp-client/udp-server: append structured JSON-lines events to FILE')
    ap.add_argument('--abort-after', type=int, default=0,
                    help='udp-client test hook: exit after N data packets, simulating an interrupted transfer')
    a = ap.parse_args()
    global LOG_PATH
    LOG_PATH = a.log
    if a.mode.endswith('client') and not a.file:
        ap.error('client modes require --file')
    if a.mode == 'tcp-server': tcp_server(a.host, a.port, a.out, a.cert, a.keyfile)
    elif a.mode == 'tcp-client': tcp_client(a.host, a.port, a.file, a.cert, delay=a.delay, speed=a.speed, interrupt=a.interrupt)
    elif a.mode == 'udp-server': udp_server(a.host, a.port, a.out)
    else: udp_client(a.host, a.port, a.file, delay=a.delay, speed=a.speed, loss=a.loss, interrupt=a.interrupt,
                     resume=a.resume, abort_after=a.abort_after)
if __name__ == '__main__': main()
