# Ferocious Fifteen: Secure File Transfer with TCP and UDP

**CS 4220 / Fall 2026 | Project Option 1**

Educational AI-assisted STARTER CODE. No original team implementation or tests are claimed until team members run, inspect and adapt it. Keep all tests on `127.0.0.1` (your own computer) or an instructor-approved isolated test network. Do not commit private keys or run attacks on campus/public systems.

## Step 1: Install tools (Windows)

Install Python 3.10+ from https://www.python.org/downloads/ (check **Add python.exe to PATH** if shown), Git from https://git-scm.com/downloads and Visual Studio Code from https://code.visualstudio.com/ . Open **PowerShell** in the folder with this README.

Check Python: `py --version`. If `py` isn't available, try `python --version` and replace `py` below with `python`.

## Step 2: Create a Python environment

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe setup_local.py
```

`setup_local.py` creates local TLS credentials and a secret UDP key. They are ignored by Git. **Never share or upload `key.pem` or `transfer_key.txt`.**

## Step 3: TCP transfer (2 PowerShell windows)

Open TWO PowerShell terminals in this project folder.

Terminal 1 (server):
```powershell
.\.venv\Scripts\python.exe transfer.py tcp-server --host 127.0.0.1 --port 8443 --out received_tcp
```

Terminal 2 (client):
```powershell
.\.venv\Scripts\python.exe transfer.py tcp-client --host 127.0.0.1 --port 8443 --file sample.txt --cert cert.pem
```

The client should print `"verified": true`. The server writes `received_tcp/sample.txt`.
Stop the server with **Ctrl+C** in Terminal 1.

## Step 4: UDP transfer (2 PowerShell windows)

Use a new pair of terminals or reuse the previous windows. In **each** terminal, run this command to load the SAME local secret key:

```powershell
$env:TRANSFER_KEY = (Get-Content .\transfer_key.txt -Raw).Trim()
```

Terminal 1 (server):
```powershell
.\.venv\Scripts\python.exe transfer.py udp-server --host 127.0.0.1 --port 8444 --out received_udp
```

Terminal 2 (client):
```powershell
.\.venv\Scripts\python.exe transfer.py udp-client --host 127.0.0.1 --port 8444 --file sample.txt
```

Client output should include `"retransmits": 0` on a clean loopback connection (may differ). The UDP server will print `"verified": true` if the received hash matches. UDP receiver file is named with an ID prefix, e.g. `received_udp/<id>_sample.txt`. Stop server with **Ctrl+C**.

### Resuming an interrupted UDP transfer (extension)

Add `--resume` to the UDP client. If the transfer is interrupted (client killed, network down, server restarted), run the **same command again** and it continues from the last chunk the server saved instead of starting over:

```powershell
.\.venv\Scripts\python.exe transfer.py udp-client --host 127.0.0.1 --port 8444 --file sample.txt --resume
```

How it works: with `--resume` the server keeps unfinished data as `received_udp/<fileid>_<name>.part` (`fileid` comes from the file's name, size and SHA-256). On a new START packet the server's ACK says how many bytes it already has, and the client skips those chunks. Every attempt still uses a new random transfer ID, so AES-GCM nonces are never reused. When the SHA-256 matches, the `.part` file becomes `<id>_<name>`; if it doesn't match, the partial is deleted and the next attempt starts clean. The client prints `"resumed_from": <bytes>`. Without `--resume`, behaviour is unchanged and nothing is kept after a failure. Test it with `python -m unittest test_resume -v`; `--abort-after N` stops the client after N data packets to simulate an interruption. Limits: UDP only (TCP resume is not implemented), and `.part` files are not expired automatically.

### Structured logs and measured traffic (UDP)

Add `--log FILE` to `udp-server` or `udp-client` and each one appends JSON lines (one event per line, with a UTC time, `role`, and `event`). Client events: `start`, `retransmit` (with `seq`, `attempt`, `reason`: `simulated_loss`, `timeout`, `bad_ack`...), `resume_offset`, `interruption`, `server_error`, `aborted`, `failed`, `done`. Server events: `session_start`, `session_end` (with `verified`), `packet_rejected` (modified, forged or short packets), `replay_rejected`, `duplicate_start`, `error_sent`, `session_paused`, `session_removed`. Logs contain file names and sizes but never keys or file contents.

The client's final JSON line now also reports measured traffic: `packets_sent`, `acks_received`, `packets_dropped_sim` (packets the simulated link dropped), `wire_bytes` and `overhead_bytes`. A datagram counts as its UDP payload plus 28 bytes (20 IPv4 + 8 UDP header); `overhead_bytes` there is everything on the wire except the file bytes sent in that run.

`benchmark.py` reports overhead at the same layer for both protocols in two columns: `overhead_bytes` (what the protocol adds above IP) and `ip_header_bytes` (network headers). UDP is counted by the client. TCP is measured by `CountingRelay`, a small transparent relay the TCP client goes through in one extra measurement pass per condition (the timed runs go direct, so the relay cannot affect timings); it counts the whole TLS stream including the handshake. The TCP IP/TCP header number is an estimate (40 bytes per data segment seen, pure ACK segments not counted); the UDP one is exact. Each row has `overhead_source` and `ip_header_source` columns saying which is which. If the relay pass fails the benchmark falls back to the old application-framing estimate and says so. Tests: `python -m unittest test_logging test_relay -v`.

### Competing traffic

`python -m unittest test_competing -v` (about 20 s) runs each main transfer (TCP, then UDP) alone and again while a second TCP transfer runs at the same time under the WiFi condition (30 Mbit/s, 15 ms, 1 % loss). It checks every SHA-256, checks that the main transfer is not starved (at most 3x slower), and prints the slowdown. Limit: conditions are produced by `sleep()` inside each client, so the flows do not share one real bottleneck; the test shows they coexist without corruption, not that they split bandwidth fairly.

## Step 5: Check received file integrity

```powershell
.\.venv\Scripts\python.exe -c "import hashlib,pathlib; files=[pathlib.Path('sample.txt'),pathlib.Path('received_tcp/sample.txt'),*pathlib.Path('received_udp').glob('*_sample.txt')]; [(print(p,hashlib.sha256(p.read_bytes()).hexdigest())) for p in files]"
```

All hashes should be identical for a successful run. Make screenshots of commands and outcomes for project evidence, without secrets in the terminal.

## Benchmark: repeated TCP vs UDP comparison

`benchmark.py` runs the main comparison and produces the data and graphs for the report. It starts its own TCP and UDP servers on `127.0.0.1` (ports 8481 and 8482) with temporary credentials, runs a no-limit baseline plus the three course conditions (fast 100 Mbit/s / 2 ms / 0.1 %, WiFi-like 30 Mbit/s / 15 ms / 1 %, cellular-like 10 Mbit/s / 60 ms / 1.5 %) for both protocols, and repeats everything 5 times, interleaved. It also checks the SHA-256 of every received file.

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-bench.txt
.\.venv\Scripts\python.exe benchmark.py                   # full run, about 3.5 minutes, writes .\results\
.\.venv\Scripts\python.exe benchmark.py --reps 2 --conditions fast   # quick check
.\.venv\Scripts\python.exe benchmark.py --graphs-only     # redraw graphs from results\summary.csv
```

Outputs in `results/`: `raw_runs.csv` (one row per run), `summary.csv` (mean, standard deviation, min, max, failures, extra time versus the no-limit baseline), `benchmark.jsonl` (structured log), `time.png` and `goodput.png`. The command exits non-zero if any run failed or any received file did not match.

Known limits, state them in the report: conditions are produced by `sleep()` calls inside `transfer.py`, not by a network emulator; the UDP client simulates loss but the TCP client has no loss model (the summary has a `loss_modelled` column); the TCP client waits for an application-level ACK after every frame, so it does not use TCP streaming; `overhead_est_bytes` is an estimate from protocol framing, not a packet capture (IP/TCP/UDP/TLS headers excluded).

## Step 6: Upload to GitHub

From the root of your **cloned** repository, copy `transfer.py`, `setup_local.py`, `requirements.txt`, `sample.txt`, `.gitignore`, `AI_USE.md` and this README into it; then:

```powershell
git status
git add README.md transfer.py setup_local.py requirements.txt sample.txt .gitignore AI_USE.md
git commit -m "Add initial TCP and UDP prototype scaffold"
git push origin main
```

Check `git status` / `git diff --cached` before committing. If any secret or private file is staged, STOP and remove it from staging. Use GitHub Desktop or the GitHub website if command-line Git is unfamiliar.

## Roles proposed (confirm as a team)
- **Jace Tiguila:** TCP/TLS client/server and concurrent TCP clients.
- **Kevin Fish:** UDP sequence/ACK/retry handling, secure packets and duplicate/replay rules.
- **Akshit Calonia:** testing, reproducible comparisons, metrics and charts, integration, report/demo.

## What remains for the final project

This is NOT final-ready. Team must write/review the main networking code themselves. Requirements from instructor:
- ~~Define start/data/error/end protocol messages; handle TCP partial reads/writes and two concurrent clients.~~(Done 12/1/2026)
- ~~UDP packets with numbering, ACKs, timeouts, retransmissions, duplicate/replay rejection, file assembly and authenticated encryption.~~
- Automated tests, structured logs, scripts to reproduce results, and at least 6 documented tests.
- Compare TCP and UDP under: 100 Mbit/s, 2 ms one-way delay, 0.1% loss; 30 Mbit/s, 15 ms, 1% loss; 10 Mbit/s, 60 ms, 1.5% loss.
- Include packet loss, 3-second interruption (or sudden change), a second TCP transfer sharing the link, a safe modified/replayed packet test, and final SHA-256 file checks.
- Repeat main comparison at least 5 times, report variation as well as time, goodput, overhead, recovery time, failures and fairness.
- Keep full AI conversation logs plus `AI_USE.md`, citation/licensing records, and contributions.

### Important prototype limitations
- UDP uses **stop-and-wait**, so it's slower than TCP and has no sophisticated congestion control. That may be an acceptable baseline but needs team evaluation.
- No traffic emulation, multi-client UDP scale test, interruption/replay test harness, automated performance graphs, or complete structured logging yet.
- UDP server session handling and teardown need review, stronger final result signaling, and better bounds on state; review TLS certificate trust and do not reuse demo credentials.
- Never describe initial code as wholly student-written. AI was used to scaffold this prototype.

## Instructor guide
See the class's `CSC4220_6220_Final_Project_Guide.docx`, Option 1 and common requirements. Note: only one-page midterm update (DOCX/PDF) is required for the midterm; code helps demonstrate progress and is for the eventual final deliverables.
