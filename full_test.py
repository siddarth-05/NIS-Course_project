#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Full End-to-End IDS Test
========================
1. Kills any leftover process on port 5000 / 9999
2. Starts application.py (loads model, echo server on :9999)
3. Opens http://127.0.0.1:5000/ to trigger the sniffer thread
4. Sends  BENIGN  traffic  (HTTP-style flows) -> expects Benign labels
5. Sends  MALICIOUS traffic (Hulk DoS + Brute Force) -> expects attack labels
6. Reads output_logs.csv and prints a pass/fail table
"""
from __future__ import annotations
import io, os, sys, time, socket, random, subprocess, webbrowser, csv, threading
from pathlib import Path

# Force UTF-8 output on Windows so Unicode chars don't crash the cp1252 console
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

PROJECT = Path(__file__).parent
VENV_PY  = PROJECT / 'venv310' / 'Scripts' / 'python.exe'
if not VENV_PY.exists():
    VENV_PY = Path(sys.executable)

LOG = PROJECT / 'output_logs.csv'
APP = PROJECT / 'application.py'
TRAFFIC = PROJECT / 'tools' / 'anomaly_traffic.py'

BENIGN_PORT  = 9999   # echo server started by application.py
ATTACK_PORT  = 9999
BENIGN_SPORT_BASE = 41000
ATTACK_SPORT_BASE = 51000

WAIT_STARTUP   = 10   # seconds to wait for Flask + model to load
WAIT_CLASSIFY  = 8    # seconds after traffic before reading log


# ─────────────────────────────────────────────────────────────────────────────
def kill_port(port: int):
    """Kill whatever is listening on *port* (Windows netstat / taskkill)."""
    try:
        out = subprocess.check_output(
            f'netstat -ano | findstr ":{port} "',
            shell=True, text=True, stderr=subprocess.DEVNULL)
        for line in out.strip().splitlines():
            parts = line.split()
            if len(parts) >= 5 and f':{port}' in parts[1]:
                pid = parts[-1]
                subprocess.run(f'taskkill /PID {pid} /F',
                               shell=True, capture_output=True)
    except Exception:
        pass


def wait_for_port(host: str, port: int, timeout: float = 30) -> bool:
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            s = socket.create_connection((host, port), timeout=1)
            s.close()
            return True
        except OSError:
            time.sleep(0.5)
    return False


# ─────────────────────────────────────────────────────────────────────────────
def send_benign(n: int = 8, sport_base: int = BENIGN_SPORT_BASE, pace: tuple[float, float] = (0.1, 0.5)):
    """Send normal HTTP-style flows (expect Benign classification)."""
    requests = [
        b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Mozilla/5.0\r\n"
        b"Accept: text/html\r\nConnection: close\r\n\r\n",
        b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\n\r\n",
        b"GET /favicon.ico HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"POST /api HTTP/1.1\r\nHost: localhost\r\nContent-Length: 27\r\n\r\n"
        b'{"user":"test","page":"home"}',
    ]
    sent = 0
    print(f"  Sending {n} benign flows -> :{BENIGN_PORT}")
    for idx in range(n):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.bind(('127.0.0.1', sport_base + idx))
            s.connect(('127.0.0.1', BENIGN_PORT))
            for _ in range(random.randint(1, 3)):
                s.sendall(random.choice(requests))
                time.sleep(random.uniform(0.05, 0.3))
                try: s.recv(4096)
                except: pass
            try: s.shutdown(socket.SHUT_RDWR)
            except: pass
            s.close()
            sent += 1
        except Exception as e:
            print(f"    [warn] benign send: {e}")
        time.sleep(random.uniform(*pace))
    print(f"  {sent}/{n} benign flows sent")
    return sent


def send_attack(profile: str, n_flows: int, sport_base: int = ATTACK_SPORT_BASE) -> bool:
    """Launch anomaly_traffic.py for a given profile."""
    print(f"\n  Sending ATTACK ({profile!r}, {n_flows} flows) -> :{ATTACK_PORT}")
    r = subprocess.run(
        [str(VENV_PY), str(TRAFFIC),
         '--profile', profile,
         '--dport',   str(ATTACK_PORT),
         '--flows',   str(n_flows),
         '--sport-base', str(sport_base)],
        capture_output=False,
        timeout=120,
    )
    return r.returncode == 0


# ─────────────────────────────────────────────────────────────────────────────
def read_log() -> list[dict]:
    """Parse output_logs.csv into a list of flow dicts."""
    if not LOG.exists():
        return []
    flows = []
    with open(LOG, newline='', errors='replace') as fh:
        rows = list(csv.reader(fh))

    i = 0
    while i < len(rows):
        row = rows[i]
        if not row:
            i += 1
            continue
        if row[0].startswith('Flow #'):
            flow: dict = {'flow_id': row[0]}
            i += 1
            # info row
            if i < len(rows) and rows[i] and rows[i][0] == 'Flow info:':
                flow['src']  = rows[i][1] if len(rows[i]) > 1 else '?'
                flow['dst']  = rows[i][3] if len(rows[i]) > 3 else '?'
                flow['sport']= rows[i][2] if len(rows[i]) > 2 else '?'
                flow['dport']= rows[i][4] if len(rows[i]) > 4 else '?'
                i += 1
            # features row
            if i < len(rows) and rows[i] and rows[i][0] == 'Flow features:':
                i += 1
            # prediction row
            if i < len(rows) and rows[i] and rows[i][0] == 'Prediction:':
                pred_row = rows[i]
                flow['label'] = pred_row[1] if len(pred_row) > 1 else '?'
                try:
                    flow['conf'] = float(pred_row[2]) if len(pred_row) > 2 else 0.0
                except ValueError:
                    flow['conf'] = 0.0
                i += 1
            flows.append(flow)
        else:
            i += 1
    return flows


def read_runtime_events() -> dict:
    stats = {'skipped': 0}
    if not LOG.exists():
        return stats
    with open(LOG, newline='', errors='replace') as fh:
        for row in csv.reader(fh):
            if row and row[0] == 'Skipped:':
                stats['skipped'] += 1
    return stats


def flow_truth(fl: dict) -> str | None:
    try:
        sport = int(str(fl.get('sport', '?')).split('<')[0])
    except ValueError:
        return None
    if BENIGN_SPORT_BASE <= sport < BENIGN_SPORT_BASE + 1000:
        return 'benign'
    if ATTACK_SPORT_BASE <= sport < ATTACK_SPORT_BASE + 1000:
        return 'attack'
    return None


# ─────────────────────────────────────────────────────────────────────────────
def print_table(flows: list[dict]):
    RESET = '\033[0m'; RED = '\033[31m'; GREEN = '\033[32m'; YELLOW = '\033[33m'; BOLD = '\033[1m'

    print(f"\n{'='*72}")
    monitored_flows = [fl for fl in flows if str(fl.get('dport', '?')) == str(ATTACK_PORT) and flow_truth(fl) is not None]
    ignored_flows = len(flows) - len(monitored_flows)
    if ignored_flows:
        print(f"  Ignoring {ignored_flows} background/non-monitored classified flow(s)")
    flows = monitored_flows
    if not flows:
        print("  No monitored flows were classified.")
        print(f"{'='*72}\n")
        return
    print(f"  {'#':<5} {'Src':>15}:{'Port':<6} {'Dst':>15}:{'Port':<6} {'Label':<18} {'Conf':>7}  {'OK'}")
    print(f"{'─'*72}")

    tp = fp = tn = fn = 0
    for idx, fl in enumerate(flows):
        is_attack_flow = flow_truth(fl) == 'attack'
        label = fl.get('label', '?')
        conf  = fl.get('conf', 0.0)
        is_benign_pred = label == 'Benign'

        if is_attack_flow:
            if not is_benign_pred:
                status = f"{GREEN}TP{RESET}"; tp += 1
            else:
                status = f"{RED}FN{RESET}"; fn += 1
        else:
            if is_benign_pred:
                status = f"{GREEN}TN{RESET}"; tn += 1
            else:
                status = f"{RED}FP{RESET}"; fp += 1

        color = GREEN if (is_attack_flow and not is_benign_pred) or (not is_attack_flow and is_benign_pred) else RED
        src_plain = fl.get('src', '?').split('<')[0]   # strip HTML flags
        dst_plain = fl.get('dst', '?').split('<')[0]
        sport = fl.get('sport', '?')
        dport = fl.get('dport', '?')

        print(f"  {idx+1:<5} {src_plain:>15}:{sport:<6} {dst_plain:>15}:{dport:<6} "
              f"{color}{label:<18}{RESET} {conf*100:>6.1f}%  {status}")

    print(f"{'─'*72}")
    total = tp + fp + tn + fn
    print(f"\n{BOLD}  CONFUSION MATRIX{RESET}")
    print(f"    True  Positives (attack → attack):  {tp}")
    print(f"    True  Negatives (benign → benign):  {tn}")
    print(f"    False Positives (benign → attack):  {fp}")
    print(f"    False Negatives (attack → benign):  {fn}")
    precision = tp / (tp + fp) if (tp + fp) else float('nan')
    recall    = tp / (tp + fn) if (tp + fn) else float('nan')
    print(f"\n    Precision:  {precision*100:.1f}%" if precision == precision else "\n    Precision:  N/A (no attacks predicted)")
    print(f"    Recall:     {recall*100:.1f}%"    if recall    == recall    else "    Recall:     N/A (no attack flows sent)")
    if tp + tn + fp + fn:
        acc = (tp + tn) / (tp + tn + fp + fn)
        print(f"    Accuracy:   {acc*100:.1f}%")

    print(f"\n{'='*72}")
    all_ok = (fn == 0 and fp == 0 and tp > 0)
    if all_ok:
        print(f"  {GREEN}{BOLD}✅  ALL CHECKS PASSED — detection working perfectly!{RESET}")
    elif fn == total:
        print(f"  {RED}{BOLD}❌  ALL attacks missed — model not detecting anything (domain gap?){RESET}")
    elif fn > 0 and fp == 0:
        print(f"  {YELLOW}{BOLD}⚠️   Partial — {fn} attack(s) missed (false negatives), no false positives{RESET}")
    elif fp > 0 and fn == 0:
        print(f"  {YELLOW}{BOLD}⚠️   Partial — {fp} false alarm(s), no missed attacks{RESET}")
    else:
        print(f"  {RED}{BOLD}⚠️   Mixed results — {fn} FN, {fp} FP{RESET}")
    print(f"{'='*72}\n")


# ---------------------------------------------------------------------------
def main():
    import argparse
    ap = argparse.ArgumentParser(description='Full IDS end-to-end test')
    ap.add_argument('--report-only', action='store_true',
                    help='Skip traffic generation; just parse existing output_logs.csv')
    ap.add_argument('--benign-count', type=int, default=8,
                    help='How many benign flows to send (default 8)')
    args = ap.parse_args()

    if args.report_only:
        print("\n" + "="*72)
        print("  IDS TEST REPORT (--report-only)")
        print("="*72)
        flows = read_log()
        if not flows:
            print("  [ERROR] output_logs.csv is empty or missing.")
            sys.exit(1)
        print(f"  Found {len(flows)} classified flows\n")
        print_table(flows, benign_count=args.benign_count,
                    attack_count=len(flows) - args.benign_count)
        return

    print("\n" + "="*72)
    print("  FULL END-TO-END IDS TEST")
    print("="*72)

    # 0. Clean up
    print("\n[0] Clearing old logs and freeing ports...")
    if LOG.exists():
        LOG.unlink()
        print("    Removed old output_logs.csv")
    kill_port(5000)
    kill_port(9999)
    time.sleep(1)

    # 1. Start application.py
    print("\n[1] Starting application.py ...")
    app_proc = subprocess.Popen(
        [str(VENV_PY), str(APP)],
        cwd=str(PROJECT),
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == 'win32' else 0,
    )
    print(f"    PID: {app_proc.pid}")

    # Wait for Flask to be up
    print(f"    Waiting up to 30s for Flask on :5000 ...")
    if not wait_for_port('127.0.0.1', 5000, timeout=30):
        print("    [ERROR] Flask did not start in time. Aborting.")
        app_proc.terminate()
        sys.exit(1)
    print("    Flask is up!")

    # Verify echo server is up too
    print(f"    Waiting for echo server on :9999 ...")
    if not wait_for_port('127.0.0.1', 9999, timeout=10):
        print("    [WARN] Echo server on :9999 not responding. Attacks may not register well.")
    else:
        print("    Echo server on :9999 is up!")

    # 2. Open browser to trigger sniffer thread
    print("\n[2] Opening browser to trigger sniffer thread ...")
    webbrowser.open('http://127.0.0.1:5000/')
    time.sleep(WAIT_STARTUP)
    print(f"    Waited {WAIT_STARTUP}s for sniffer to initialise")

    # 3. Benign traffic
    print("\n[3] BENIGN TRAFFIC PHASE")
    n_benign_sent = send_benign(n=4, sport_base=BENIGN_SPORT_BASE)
    print(f"    Sleeping {WAIT_CLASSIFY}s to let warm-up benign flows terminate and classify ...")
    time.sleep(WAIT_CLASSIFY)

    # 4. Mixed traffic
    print("\n[4] MIXED TRAFFIC PHASE")
    benign_thread = threading.Thread(
        target=send_benign,
        kwargs={'n': 8, 'sport_base': BENIGN_SPORT_BASE + 100, 'pace': (0.05, 0.2)},
        daemon=True,
    )
    attack_thread = threading.Thread(
        target=send_attack,
        kwargs={'profile': 'hulk', 'n_flows': 5, 'sport_base': ATTACK_SPORT_BASE},
        daemon=True,
    )
    brute_thread = threading.Thread(
        target=send_attack,
        kwargs={'profile': 'bruteforce', 'n_flows': 12, 'sport_base': ATTACK_SPORT_BASE + 100},
        daemon=True,
    )
    benign_thread.start()
    attack_thread.start()
    time.sleep(1)
    brute_thread.start()
    benign_thread.join()
    attack_thread.join()
    brute_thread.join()
    print(f"\n    Sleeping {WAIT_CLASSIFY}s to let flows terminate and classify ...")
    time.sleep(WAIT_CLASSIFY)

    # 5. Stop the app
    print("\n[5] Stopping application.py ...")
    try:
        if sys.platform == 'win32':
            subprocess.run(['taskkill', '/F', '/T', '/PID', str(app_proc.pid)],
                           capture_output=True)
        else:
            app_proc.terminate()
        app_proc.wait(timeout=10)
    except Exception as e:
        print(f"    [warn] {e}")

    # 6. Parse and report
    print("\n[6] Parsing output_logs.csv ...")
    flows = read_log()
    runtime_events = read_runtime_events()
    if not flows:
        print("    [ERROR] output_logs.csv is empty or missing! The sniffer may not have started.")
        sys.exit(1)
    print(f"    Found {len(flows)} classified flows\n")
    print(f"    Skipped low-evidence/background flows: {runtime_events['skipped']}\n")

    # Best-effort split: benign flows come first in the log
    # n_benign_sent is how many we attempted; actual classified may differ slightly
    print_table(flows)


if __name__ == '__main__':
    main()
