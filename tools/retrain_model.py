#!/usr/bin/env python3
"""
Retrain IDS Model on Local Traffic
====================================
Captures benign and attack flows on the loopback interface,
extracts the same 39 features used by application.py, and
trains a new RandomForest classifier.

Usage (from project root, same venv):

    python tools/retrain_model.py

The script is fully self-contained:
  1. Starts a TCP echo server (keeps attack connections alive)
  2. Generates synthetic benign HTTP traffic
  3. Runs each anomaly_traffic.py attack profile
  4. Trains and saves a new model.pkl (backs up the old one)

After retraining, restart application.py to load the new model.
"""
from __future__ import annotations

import argparse
import os
import pickle
import random
import shutil
import socket
import sys
import threading
import time
import traceback

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

# -- Path setup -----------------------------------------------
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, PROJECT_ROOT)

from scapy.sendrecv import AsyncSniffer          # noqa: E402
from flow.Flow import Flow                        # noqa: E402
from flow.PacketInfo import PacketInfo            # noqa: E402

# Attack profiles live alongside this script
from anomaly_traffic import (                     # noqa: E402
    profile_hulk, profile_slowloris, profile_bruteforce,
    profile_synflood, profile_goldeneye, profile_portscan,
)

# =============================================================
#  Constants
# =============================================================

FEATURE_NAMES = [
    'FlowDuration',
    'BwdPacketLenMax', 'BwdPacketLenMin', 'BwdPacketLenMean', 'BwdPacketLenStd',
    'FlowIATMean', 'FlowIATStd', 'FlowIATMax', 'FlowIATMin',
    'FwdIATTotal', 'FwdIATMean', 'FwdIATStd', 'FwdIATMax', 'FwdIATMin',
    'BwdIATTotal', 'BwdIATMean', 'BwdIATStd', 'BwdIATMax', 'BwdIATMin',
    'FwdPSHFlags', 'FwdPackets_s',
    'MaxPacketLen', 'PacketLenMean', 'PacketLenStd', 'PacketLenVar',
    'FINFlagCount', 'SYNFlagCount', 'PSHFlagCount', 'ACKFlagCount', 'URGFlagCount',
    'AvgPacketSize', 'AvgBwdSegmentSize',
    'InitWinBytesFwd', 'InitWinBytesBwd',
    'ActiveMin', 'IdleMean', 'IdleStd', 'IdleMax', 'IdleMin',
]

PROFILE_LABELS = {
    'hulk':       'DoS',
    'slowloris':  'DoS',
    'goldeneye':  'DoS',
    'synflood':   'DDoS',
    'bruteforce': 'Brute-Force',
    'portscan':   'Probe',
}


# =============================================================
#  Flow Extraction  (mirrors application.py:newPacket logic)
# =============================================================

_current_flows: dict = {}
_completed: list = []
_lock = threading.Lock()
_FLOW_TIMEOUT = 600


def _on_packet(p):
    """Scapy callback — extract the same features as newPacket()."""
    try:
        pkt = PacketInfo()
        pkt.setDest(p)
        pkt.setSrc(p)
        pkt.setSrcPort(p)
        pkt.setDestPort(p)
        pkt.setProtocol(p)
        pkt.setTimestamp(p)
        pkt.setPSHFlag(p)
        pkt.setFINFlag(p)
        pkt.setSYNFlag(p)
        pkt.setACKFlag(p)
        pkt.setURGFlag(p)
        pkt.setRSTFlag(p)
        pkt.setPayloadBytes(p)
        pkt.setHeaderBytes(p)
        pkt.setPacketSize(p)
        pkt.setWinBytes(p)
        pkt.setFwdID()
        pkt.setBwdID()

        with _lock:
            if pkt.getFwdID() in _current_flows:
                flow = _current_flows[pkt.getFwdID()]
                if (pkt.getTimestamp() - flow.getFlowLastSeen()) > _FLOW_TIMEOUT:
                    _completed.append(flow.terminated()[:39])
                    del _current_flows[pkt.getFwdID()]
                    _current_flows[pkt.getFwdID()] = Flow(pkt)
                elif pkt.getFINFlag() or pkt.getRSTFlag():
                    flow.new(pkt, 'fwd')
                    _completed.append(flow.terminated()[:39])
                    del _current_flows[pkt.getFwdID()]
                else:
                    flow.new(pkt, 'fwd')

            elif pkt.getBwdID() in _current_flows:
                flow = _current_flows[pkt.getBwdID()]
                if (pkt.getTimestamp() - flow.getFlowLastSeen()) > _FLOW_TIMEOUT:
                    _completed.append(flow.terminated()[:39])
                    del _current_flows[pkt.getBwdID()]
                    _current_flows[pkt.getFwdID()] = Flow(pkt)
                elif pkt.getFINFlag() or pkt.getRSTFlag():
                    flow.new(pkt, 'bwd')
                    _completed.append(flow.terminated()[:39])
                    del _current_flows[pkt.getBwdID()]
                else:
                    flow.new(pkt, 'bwd')
            else:
                _current_flows[pkt.getFwdID()] = Flow(pkt)

    except AttributeError:
        pass  # not IP / TCP
    except Exception:
        traceback.print_exc()


def _flush():
    """Terminate all open flows and move them to the completed list."""
    with _lock:
        for f in _current_flows.values():
            _completed.append(f.terminated()[:39])
        _current_flows.clear()


def _drain() -> list:
    """Return and clear all completed flow feature vectors."""
    with _lock:
        out = _completed.copy()
        _completed.clear()
        return out


# =============================================================
#  TCP Echo Server
# =============================================================

class EchoServer:
    """TCP server that reads data and replies, keeping connections alive."""

    def __init__(self, host: str = '127.0.0.1', port: int = 9999):
        self.host = host
        self.port = port
        self._sock: socket.socket | None = None
        self._running = False

    def start(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(200)
        self._sock.settimeout(1)
        self._running = True
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while self._running:
            try:
                conn, _ = self._sock.accept()
                threading.Thread(target=self._handle, args=(conn,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(30)
            while self._running:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK')
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def stop(self):
        self._running = False
        if self._sock:
            self._sock.close()


# =============================================================
#  Benign Traffic Generator
# =============================================================

_HTTP_REQUESTS = [
    b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Mozilla/5.0\r\n"
    b"Accept: text/html\r\nConnection: keep-alive\r\n\r\n",

    b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\n\r\n",

    b"GET /favicon.ico HTTP/1.1\r\nHost: localhost\r\n\r\n",

    b"POST /api/data HTTP/1.1\r\nHost: localhost\r\n"
    b"Content-Type: application/json\r\nContent-Length: 27\r\n\r\n"
    b"{\"user\":\"test\",\"page\":\"home\"}",

    b"GET /static/style.css HTTP/1.1\r\nHost: localhost\r\n"
    b"Accept: text/css\r\n\r\n",

    b"GET /static/app.js HTTP/1.1\r\nHost: localhost\r\n"
    b"Accept: application/javascript\r\n\r\n",
]


def _generate_benign(host: str, port: int, n: int):
    """Send normal-looking HTTP traffic that mimics real browsing."""
    print(f"\n  Generating {n} benign flows -> {host}:{port}")
    for i in range(n):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((host, port))
            for _ in range(random.randint(1, 4)):
                s.sendall(random.choice(_HTTP_REQUESTS))
                time.sleep(random.uniform(0.05, 0.5))
                try:
                    s.recv(4096)
                except Exception:
                    pass
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()
        except Exception:
            pass
        time.sleep(random.uniform(0.1, 0.8))
        if (i + 1) % 25 == 0:
            print(f"    {i + 1}/{n} benign flows")
    print(f"    Done: {n} benign flows")


# =============================================================
#  Main
# =============================================================

def main():
    ap = argparse.ArgumentParser(
        description='Retrain IDS model on local traffic',
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument('--benign', type=int, default=500,
                    help='Nr of benign flows to generate (default: 500)')
    ap.add_argument('--port', type=int, default=9999,
                    help='Echo server port (default: 9999)')
    ap.add_argument('--iface', default='Software Loopback Interface 1',
                    help='Scapy sniff interface')
    args = ap.parse_args()

    print('\n' + '=' * 60)
    print('         IDS Model Retraining')
    print('=' * 60)

    # -- Infrastructure ----------------------------------------
    echo = EchoServer(port=args.port)
    echo.start()
    print(f'  [+] Echo server on :{args.port}')

    sniffer = AsyncSniffer(iface=args.iface, prn=_on_packet, store=0)
    sniffer.start()
    print(f'  [+] Sniffer on "{args.iface}"')
    time.sleep(1)

    all_X: list[list] = []
    all_y: list[str]  = []

    # -- Phase 1 -- Benign traffic ------------------------------
    print('\n' + '-' * 60)
    print('  PHASE 1 -- Benign traffic')
    print('-' * 60)

    _drain()  # discard startup noise
    _generate_benign('127.0.0.1', args.port, args.benign)
    time.sleep(3)
    _flush()
    benign = _drain()
    print(f'  Captured {len(benign)} benign flow vectors')
    for f in benign:
        all_X.append(f)
        all_y.append('Benign')

    # -- Phase 2 -- Attack traffic ------------------------------
    print('\n' + '-' * 60)
    print('  PHASE 2 -- Attack traffic')
    print('-' * 60)

    profiles = [
        ('hulk',       profile_hulk,       50),
        ('slowloris',  profile_slowloris,  20),
        ('goldeneye',  profile_goldeneye,  50),
        ('synflood',   profile_synflood,   100),
        ('bruteforce', profile_bruteforce, 100),
        ('portscan',   profile_portscan,   100),
    ]

    for name, fn, n_flows in profiles:
        label = PROFILE_LABELS[name]
        _drain()                                   # clear buffer
        fn(dst='127.0.0.1', dport=args.port, n_flows=n_flows)
        time.sleep(3)
        _flush()
        flows = _drain()
        print(f'  {name:12s} -> {len(flows):3d} flows  (label: {label})')
        for f in flows:
            all_X.append(f)
            all_y.append(label)

    sniffer.stop()
    echo.stop()

    # -- Phase 3 -- Training RandomForest -----------------------
    print('\n' + '-' * 60)
    print('  PHASE 3 -- Training RandomForest')
    print('-' * 60)

    X_clean, y_clean = [], []
    for feat, lab in zip(all_X, all_y):
        row = [np.nan if x in [np.inf, -np.inf] else float(x) for x in feat]
        if np.nan not in row:
            X_clean.append(row)
            y_clean.append(lab)

    X = np.array(X_clean)
    y = np.array(y_clean)

    print(f'\n  Clean samples: {len(X)}')
    for label in sorted(set(y)):
        n = int((y == label).sum())
        print(f'    {label:15s}: {n}')

    if len(set(y)) < 2:
        print('\n  ERROR: Need at least 2 classes. Aborting.')
        return

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y,
    )

    clf = RandomForestClassifier(
        n_estimators=300,
        max_depth=20,
        min_samples_leaf=2,
        random_state=42,
        class_weight='balanced_subsample',
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    acc = (y_pred == y_test).mean()
    print(f'\n  Test accuracy: {acc:.4f}\n')
    print(classification_report(y_test, y_pred))

    # Feature importance summary
    top_k = 10
    idxs = np.argsort(clf.feature_importances_)[::-1][:top_k]
    print(f'  Top {top_k} features:')
    for rank, i in enumerate(idxs, 1):
        print(f'    {rank:2d}. {FEATURE_NAMES[i]:25s}  {clf.feature_importances_[i]:.4f}')

    # -- Phase 4 -- Saving model --------------------------------
    print('\n' + '-' * 60)
    print('  PHASE 4 -- Saving model')
    print('-' * 60)

    model_dir = os.path.join(PROJECT_ROOT, 'models')
    model_path = os.path.join(model_dir, 'model.pkl')
    backup_path = os.path.join(model_dir, 'model_cicids.pkl.bak')

    if os.path.exists(model_path) and not os.path.exists(backup_path):
        shutil.copy2(model_path, backup_path)
        print(f'  Backed up original -> model_cicids.pkl.bak')

    with open(model_path, 'wb') as fh:
        pickle.dump(clf, fh)
    print(f'  Saved new model -> model.pkl')

    # Rebuild LIME explainer on the new training data
    try:
        import dill                                            # noqa: E402
        from lime import lime_tabular                          # noqa: E402

        explainer = lime_tabular.LimeTabularExplainer(
            X_train,
            feature_names=FEATURE_NAMES,
            class_names=clf.classes_.tolist(),
            kernel_width=5,
        )
        exp_path = os.path.join(model_dir, 'explainer')
        bak_exp  = os.path.join(model_dir, 'explainer_cicids.bak')
        if os.path.exists(exp_path) and not os.path.exists(bak_exp):
            shutil.copy2(exp_path, bak_exp)
        with open(exp_path, 'wb') as fh:
            dill.dump(explainer, fh)
        print(f'  Saved new LIME explainer -> explainer')
    except Exception as e:
        print(f'  WARNING: Could not rebuild LIME explainer: {e}')

    print('\n' + '=' * 60)
    print('  RETRAINING COMPLETE')
    print('  Restart application.py to use the new model.')
    print('=' * 60 + '\n')


if __name__ == '__main__':
    main()
