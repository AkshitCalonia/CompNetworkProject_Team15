"""Repeatable TCP vs UDP benchmark for the main comparison.

Runs every (network condition x protocol) pair `--reps` times against freshly started local servers and writes
  raw_runs.csv     one row per run
  summary.csv      mean / stdev / min / max per condition and protocol
  benchmark.jsonl  structured log, one JSON line per run
  time.png, goodput.png   graphs of the summary (needs matplotlib)

Usage:  python benchmark.py                       (5 repetitions, all three conditions)
        python benchmark.py --reps 2 --conditions fast
Everything stays on 127.0.0.1. The network conditions are produced by transfer.py's --speed/--delay/--loss options.
"""
import argparse
import csv
import hashlib
import json
import math
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHUNK = 900   # must match transfer.py
# name: (speed limit Mbit/s, one way delay ms, packet loss %), from the course guide's common conditions
CONDITIONS = {
    'baseline': (0, 0, 0.0),   # no limits: reference for recovery time, not one of the required conditions
    'fast': (100, 2, 0.1),
    'wifi': (30, 15, 1.0),
    'cellular': (10, 60, 1.5),
}
TCP_PORT, UDP_PORT, RELAY_PORT = 8481, 8482, 8483
IP_UDP_HEADER, IP_TCP_HEADER = 28, 40   # IPv4 + UDP, IPv4 + TCP (no options)
COLORS = {'TCP': '#0072B2', 'UDP': '#E69F00'}   # colour-blind-safe pair


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(65536), b''):
            h.update(block)
    return h.hexdigest()


class CountingRelay:
    """Transparent TCP relay on 127.0.0.1 that counts the bytes passing through in each direction.

    The TCP client connects to the relay instead of the server, so the TLS stream (handshake, record headers, framing
    and ACK frames) is measured without touching transfer.py. It is used for a separate measurement pass, never for the
    timed runs, so it cannot slow the TCP timings.
    """

    def __init__(self, listen_port, target_port):
        self.target_port = target_port
        self.lock = threading.Lock()
        self.pipes = []
        self.reset()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', listen_port))
        self.sock.listen(5)
        threading.Thread(target=self._accept, daemon=True).start()

    def reset(self):
        with self.lock:
            self.bytes = {'c2s': 0, 's2c': 0}
            self.chunks = 0   # non-empty reads, a proxy for how many data segments crossed the link
            self.pipes = []

    def _accept(self):
        while True:
            try:
                client, _ = self.sock.accept()
                server = socket.create_connection(('127.0.0.1', self.target_port))
            except OSError:
                return
            for src, dst, key in ((client, server, 'c2s'), (server, client, 's2c')):
                t = threading.Thread(target=self._pipe, args=(src, dst, key), daemon=True)
                self.pipes.append(t)
                t.start()

    def _pipe(self, src, dst, key):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                with self.lock:
                    self.bytes[key] += len(data)
                    self.chunks += 1
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def wait_idle(self, timeout=5):
        for t in list(self.pipes):
            t.join(timeout)

    def close(self):
        self.sock.close()


def overhead_estimate(protocol, size, name, retransmits):
    """Extra bytes beyond the file payload, from the protocol's own framing (ESTIMATE, not a capture).

    Counts application-layer bytes only: TCP = 4 length + 4 sequence + 1 type per frame plus a 9 byte ACK frame back;
    UDP = 12 nonce + 16 GCM tag + 1 type per packet plus a 29 byte ACK back; START metadata; and for UDP one average
    packet per retransmission. IP, TCP, UDP and TLS record headers are not included.
    """
    records = math.ceil(size / CHUNK) + 2 if size else 2
    start = len(json.dumps({'name': name, 'size': size, 'sha256': '0' * 64}))
    if protocol == 'TCP':
        return records * 9 * 2 + start
    per_packet = 12 + 16 + 1
    base = records * per_packet * 2 + start
    avg_packet = (size + base) / records
    return round(base + retransmits * avg_packet)


def run_client(protocol, condition, sample, env, tmp, cert, timeout, tcp_port=TCP_PORT):
    speed, delay, loss = CONDITIONS[condition]
    mode = 'tcp-client' if protocol == 'TCP' else 'udp-client'
    cmd = [sys.executable, str(HERE / 'transfer.py'), mode, '--file', str(sample),
           '--port', str(tcp_port if protocol == 'TCP' else UDP_PORT)]
    if protocol == 'TCP':
        cmd += ['--cert', str(cert)]
    if speed:
        cmd += ['--speed', str(speed)]
    if delay:
        cmd += ['--delay', str(delay)]
    if protocol == 'UDP' and loss:
        cmd += ['--loss', str(loss)]   # transfer.py's TCP client has no loss model
    try:
        p = subprocess.run(cmd, cwd=HERE, env=env, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {'ok': False, 'error': f'timeout after {timeout}s'}
    if p.returncode != 0:
        return {'ok': False, 'error': (p.stderr.strip().splitlines() or ['non-zero exit'])[-1][:200]}
    try:
        return {'ok': True, 'log': json.loads(p.stdout.strip().splitlines()[-1])}
    except (ValueError, IndexError):
        return {'ok': False, 'error': 'client printed no JSON result'}


def newest_new_file(folder, before):
    now = {p: p.stat().st_mtime for p in folder.iterdir() if p.is_file()}
    fresh = [p for p in now if p not in before]
    return max(fresh, key=lambda p: now[p]) if fresh else None


def stdev(values):
    return statistics.stdev(values) if len(values) > 1 else 0.0


def summarize(rows, conditions):
    out = []
    for cond in conditions:
        for proto in ('TCP', 'UDP'):
            runs = [r for r in rows if r['condition'] == cond and r['protocol'] == proto]
            good = [r for r in runs if r['ok'] and r['hash_ok']]
            times = [r['seconds'] for r in good]
            rates = [r['goodput_mbps'] for r in good]
            out.append({
                'condition': cond, 'protocol': proto, 'runs': len(runs), 'failed': len(runs) - len(good),
                'time_mean_s': round(statistics.mean(times), 3) if times else '',
                'time_stdev_s': round(stdev(times), 3) if times else '',
                'time_min_s': min(times) if times else '', 'time_max_s': max(times) if times else '',
                'goodput_mean_mbps': round(statistics.mean(rates), 3) if rates else '',
                'goodput_stdev_mbps': round(stdev(rates), 3) if rates else '',
                'retransmits_mean': round(statistics.mean(r['retransmits'] for r in good), 1) if good and proto == 'UDP' else '',
                'overhead_bytes_mean': round(statistics.mean(r['overhead_bytes'] for r in good)) if good else '',
                'overhead_source': good[0]['overhead_source'] if good else '',
                'ip_header_bytes_mean': round(statistics.mean(r['ip_header_bytes'] for r in good)) if good and all(r['ip_header_bytes'] != '' for r in good) else '',
                'ip_header_source': good[0]['ip_header_source'] if good else '',
                'loss_modelled': 'yes' if proto == 'UDP' and CONDITIONS[cond][2] else 'no',
            })
    base = {s['protocol']: s['time_mean_s'] for s in out if s['condition'] == 'baseline'}
    for s in out:   # recovery/extra time versus the same protocol with no limits
        b = base.get(s['protocol'])
        s['extra_time_vs_baseline_s'] = round(s['time_mean_s'] - b, 3) if s['time_mean_s'] != '' and b not in (None, '') else ''
    return out


def write_csv(path, rows):
    with open(path, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def draw_graphs(summary, out_dir, reps, file_name):
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
    except ImportError:
        print('matplotlib not installed: skipping graphs (pip install -r requirements-bench.txt)')
        return
    conds = [c for c in CONDITIONS if c != 'baseline' and any(s['condition'] == c for s in summary)]
    for metric, label, fname in (('time', 'Transfer time (seconds)', 'time.png'),
                                 ('goodput', 'Useful data rate (Mbit/s)', 'goodput.png')):
        fig, ax = plt.subplots(figsize=(7, 4.2))
        width = 0.38
        for i, proto in enumerate(('TCP', 'UDP')):
            rows = [next(s for s in summary if s['condition'] == c and s['protocol'] == proto) for c in conds]
            means = [r[f'{metric}_mean_{"s" if metric == "time" else "mbps"}'] or 0 for r in rows]
            errs = [r[f'{metric}_stdev_{"s" if metric == "time" else "mbps"}'] or 0 for r in rows]
            xs = [x + (i - 0.5) * width for x in range(len(conds))]
            ax.bar(xs, means, width, yerr=errs, capsize=4, color=COLORS[proto], label=proto)
        ax.set_xticks(range(len(conds)))
        ax.set_xticklabels([f'{c}\n{CONDITIONS[c][0]} Mbit/s, {CONDITIONS[c][1]} ms, {CONDITIONS[c][2]}% loss' for c in conds],
                           fontsize=8)
        ax.set_ylabel(label)
        ax.set_title(f'TCP vs UDP, {file_name}: mean of {reps} runs (error bars = 1 standard deviation)', fontsize=10)
        ax.legend(frameon=False)
        ax.spines[['top', 'right']].set_visible(False)
        fig.tight_layout(rect=(0, 0.04, 1, 1))
        fig.text(0.01, 0.01, 'Loss is simulated for UDP only; the TCP client in transfer.py has no loss model.',
                 fontsize=7, color='#444444')
        fig.savefig(out_dir / fname, dpi=150)
        plt.close(fig)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--reps', type=int, default=5, help='repetitions per condition and protocol (guide requires 5)')
    ap.add_argument('--file', default=str(HERE / 'sample.txt'))
    ap.add_argument('--out-dir', default=str(HERE / 'results'))
    ap.add_argument('--conditions', nargs='+', default=['fast', 'wifi', 'cellular'], choices=[c for c in CONDITIONS if c != 'baseline'])
    ap.add_argument('--timeout', type=int, default=180, help='seconds before a single run counts as failed')
    ap.add_argument('--no-graphs', action='store_true')
    ap.add_argument('--graphs-only', action='store_true',
                    help='redraw the graphs from an existing summary.csv in --out-dir; runs nothing')
    a = ap.parse_args()

    sample = Path(a.file).resolve()
    out_dir = Path(a.out_dir).resolve()
    if a.graphs_only:
        with open(out_dir / 'summary.csv', encoding='utf-8') as f:
            summary = list(csv.DictReader(f))
        for s in summary:
            for k, v in s.items():
                if k.endswith(('_s', '_mbps')) and v != '':
                    s[k] = float(v)
        draw_graphs(summary, out_dir, summary[0]['runs'], sample.name)
        print(f'redrew graphs in {out_dir}')
        return
    out_dir.mkdir(parents=True, exist_ok=True)
    size, want = sample.stat().st_size, sha256(sample)
    conditions = ['baseline'] + a.conditions
    print(f'{a.reps} reps x {len(conditions)} conditions x 2 protocols; expect roughly {a.reps * 40} s on the full set.')

    with tempfile.TemporaryDirectory(prefix='bench_') as t:
        tmp = Path(t)
        subprocess.run([sys.executable, str(HERE / 'setup_local.py')], cwd=tmp, check=True, capture_output=True)
        cert, keyfile = tmp / 'cert.pem', tmp / 'key.pem'
        env = dict(os.environ, TRANSFER_KEY=(tmp / 'transfer_key.txt').read_text().strip())
        tcp_out, udp_out = tmp / 'tcp', tmp / 'udp'
        servers = [
            subprocess.Popen([sys.executable, str(HERE / 'transfer.py'), 'tcp-server', '--port', str(TCP_PORT),
                              '--out', str(tcp_out), '--cert', str(cert), '--keyfile', str(keyfile)],
                             cwd=HERE, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
            subprocess.Popen([sys.executable, str(HERE / 'transfer.py'), 'udp-server', '--port', str(UDP_PORT),
                              '--out', str(udp_out)],
                             cwd=HERE, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
        time.sleep(1.0)
        rows, log = [], open(out_dir / 'benchmark.jsonl', 'w', encoding='utf-8')
        # Measurement pass: one TCP transfer per condition through the counting relay. TCP framing is deterministic, so
        # one pass is enough; the timed repetitions below go direct to the server and are not slowed by the relay.
        tcp_measured = {}
        relay = CountingRelay(RELAY_PORT, TCP_PORT)
        try:
            for cond in conditions:
                relay.reset()
                res = run_client('TCP', cond, sample, env, tmp, cert, a.timeout, tcp_port=RELAY_PORT)
                relay.wait_idle()
                if res['ok']:
                    total = relay.bytes['c2s'] + relay.bytes['s2c']
                    tcp_measured[cond] = {'overhead_bytes': total - size, 'ip_header_bytes': IP_TCP_HEADER * relay.chunks}
                    print(f"relay    {cond:<8} TCP  {total} bytes through the relay ({total - size} beyond the file)")
                else:
                    print(f"relay    {cond:<8} TCP  measurement FAILED ({res['error']}); falling back to the estimate")
        finally:
            relay.close()
        try:
            # Interleave protocols and conditions inside each repetition so slow drift hits both equally.
            for rep in range(1, a.reps + 1):
                for cond in conditions:
                    for proto in ('TCP', 'UDP'):
                        folder = tcp_out if proto == 'TCP' else udp_out
                        before = {p: 0 for p in folder.iterdir()} if folder.exists() else {}
                        res = run_client(proto, cond, sample, env, tmp, cert, a.timeout)
                        row = {'rep': rep, 'condition': cond, 'protocol': proto, 'ok': res['ok'], 'seconds': '',
                               'goodput_mbps': '', 'retransmits': '', 'overhead_bytes': '', 'overhead_source': '', 'ip_header_bytes': '', 'ip_header_source': '',
                               'hash_ok': False,
                               'error': res.get('error', '')}
                        if res['ok']:
                            secs = res['log']['seconds']
                            got = newest_new_file(folder, before) if folder.exists() else None
                            row.update({
                                'seconds': secs,
                                'goodput_mbps': round(size * 8 / max(secs, 0.001) / 1e6, 4),
                                'retransmits': res['log'].get('retransmits', 0) if proto == 'UDP' else '',
                                'hash_ok': bool(got and sha256(got) == want)})
                            if proto == 'UDP' and 'overhead_bytes' in res['log']:
                                # Counted by the client: every datagram it sent (including simulated drops) and every ACK
                                # it received. overhead_bytes is the UDP payload beyond the file; the 28 byte IPv4+UDP header
                                # of each datagram is reported separately so both protocols compare at the same layer.
                                lg = res['log']
                                datagrams = lg['packets_sent'] + lg['packets_dropped_sim'] + lg['acks_received']
                                row['ip_header_bytes'] = IP_UDP_HEADER * datagrams
                                row['overhead_bytes'] = lg['overhead_bytes'] - row['ip_header_bytes']
                                row['overhead_source'] = 'measured by the UDP client'
                                row['ip_header_source'] = 'exact (28 bytes per datagram)'
                            elif proto == 'TCP' and cond in tcp_measured:
                                row['overhead_bytes'] = tcp_measured[cond]['overhead_bytes']
                                row['ip_header_bytes'] = tcp_measured[cond]['ip_header_bytes']
                                row['overhead_source'] = 'measured at a relay (whole TLS stream incl. handshake)'
                                row['ip_header_source'] = 'estimate (40 bytes per data segment; pure ACK segments not counted)'
                            else:
                                row['overhead_bytes'] = overhead_estimate(proto, size, sample.name, row['retransmits'] or 0)
                                row['overhead_source'] = 'estimate (application framing only)'
                                row['ip_header_bytes'] = ''
                                row['ip_header_source'] = 'not counted'
                            if not row['hash_ok']:
                                row['error'] = 'received file missing or SHA-256 differs'
                        rows.append(row)
                        log.write(json.dumps({'time': datetime.now(timezone.utc).isoformat(timespec='seconds'), **row}) + '\n')
                        log.flush()
                        print(f"rep {rep} {cond:<8} {proto}  " + (f"{row['seconds']:>7} s  ok={row['hash_ok']}" if res['ok'] else 'FAILED ' + row['error']))
        finally:
            log.close()
            for s in servers:
                s.terminate()
            for s in servers:
                try:
                    s.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    s.kill()

    summary = summarize(rows, conditions)
    write_csv(out_dir / 'raw_runs.csv', rows)
    write_csv(out_dir / 'summary.csv', summary)
    if not a.no_graphs:
        draw_graphs(summary, out_dir, a.reps, sample.name)
    print(f"\n{'condition':<9} {'proto':<5} {'mean s':>8} {'stdev':>7} {'Mbit/s':>8} {'extra s':>8} {'failed':>6}")
    for s in summary:
        print(f"{s['condition']:<9} {s['protocol']:<5} {s['time_mean_s']!s:>8} {s['time_stdev_s']!s:>7} "
              f"{s['goodput_mean_mbps']!s:>8} {s['extra_time_vs_baseline_s']!s:>8} {s['failed']:>6}")
    print(f'\nwrote {out_dir}')
    sys.exit(1 if any(not r['ok'] or not r['hash_ok'] for r in rows) else 0)


if __name__ == '__main__':
    main()
