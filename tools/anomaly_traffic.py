#!/usr/bin/env python3
"""
Anomaly Traffic Generator for APT Detection System
===================================================
Generates real TCP flows whose statistical signatures match CICIDS-style
attack patterns the Random Forest classifier was trained on.

Each "profile" controls the knobs the classifier cares about:
  - packets per flow, packet sizes, inter-packet delay (IAT)
  - number of connections, reconnection speed
  - flow duration (long-lived vs. short bursts)

Run in a SECOND terminal (same venv):

  python tools/anomaly_traffic.py --profile hulk
  python tools/anomaly_traffic.py --profile slowloris
  python tools/anomaly_traffic.py --profile bruteforce
  python tools/anomaly_traffic.py --profile synflood
  python tools/anomaly_traffic.py --profile all       # runs each profile in sequence
"""
from __future__ import annotations

import argparse
import os
import random
import socket
import sys
import time

# ─────────────────────────────────────────────────────────
#  Attack Profile Implementations
# ─────────────────────────────────────────────────────────

def _connect(dst: str, dport: int, timeout: float = 5.0, sport: int | None = None) -> socket.socket | None:
    """Open a TCP connection; return socket or None on failure."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        if sport is not None:
            s.bind(('127.0.0.1', sport))
        s.connect((dst, dport))
        return s
    except (ConnectionRefusedError, OSError) as exc:
        print(f"  [!] connect {dst}:{dport} failed — {exc}")
        return None


def _close(s: socket.socket) -> None:
    try:
        s.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    s.close()


def profile_hulk(dst: str, dport: int, n_flows: int = 6, sport_base: int | None = None) -> None:
    """
    DoS Hulk — high-volume flood.
    Many large packets sent as fast as possible per connection.
    Signature: very high FwdPackets/s, large MaxPacketLen, tiny FlowIATMean.
    """
    print(f"\n{'='*60}")
    print(f"  PROFILE: DoS Hulk  ({n_flows} flows -> {dst}:{dport})")
    print(f"  Large packets, max speed, no delay")
    print(f"{'='*60}")
    for i in range(n_flows):
        s = _connect(dst, dport, sport=None if sport_base is None else sport_base + i)
        if not s:
            continue
        n_pkts = random.randint(40, 80)
        print(f"  Flow {i+1}/{n_flows}: {n_pkts} packets, 8-64KB each, no delay")
        for _ in range(n_pkts):
            size = random.randint(8000, 65000)
            try:
                s.sendall(os.urandom(size))
            except (BrokenPipeError, ConnectionResetError, OSError):
                break
            # Essentially zero delay — max packet rate
            time.sleep(random.uniform(0, 0.002))
        _close(s)
        time.sleep(random.uniform(0.05, 0.15))


def profile_slowloris(dst: str, dport: int, n_flows: int = 4, sport_base: int | None = None) -> None:
    """
    DoS Slowloris — hold connections open, trickle tiny data.
    Signature: very long FlowDuration, huge FlowIATMax, tiny packets,
    low FwdPackets/s.
    """
    print(f"\n{'='*60}")
    print(f"  PROFILE: DoS Slowloris  ({n_flows} flows -> {dst}:{dport})")
    print(f"  Tiny packets, very slow drip, long-held connections")
    print(f"{'='*60}")
    for i in range(n_flows):
        s = _connect(dst, dport, timeout=30, sport=None if sport_base is None else sport_base + i)
        if not s:
            continue
        hold_secs = random.uniform(8, 20)
        n_pkts = random.randint(6, 15)
        delay = hold_secs / n_pkts
        print(f"  Flow {i+1}/{n_flows}: {n_pkts} tiny packets over {hold_secs:.1f}s "
              f"(~{delay:.1f}s apart)")
        for k in range(n_pkts):
            try:
                # Send 1-16 bytes — just enough to keep the connection alive
                s.sendall(os.urandom(random.randint(1, 16)))
            except (BrokenPipeError, ConnectionResetError, OSError):
                break
            time.sleep(delay + random.uniform(-0.2, 0.2))
        _close(s)
        time.sleep(random.uniform(0.1, 0.3))


def profile_bruteforce(dst: str, dport: int, n_flows: int = 25, sport_base: int | None = None) -> None:
    """
    FTP/SSH Patator (brute force) — many rapid short connections.
    Each flow sends a small payload (simulating a login attempt) then closes.
    Signature: many flows from same src, short duration, small packets,
    very fast reconnection.
    """
    print(f"\n{'='*60}")
    print(f"  PROFILE: Brute Force  ({n_flows} flows -> {dst}:{dport})")
    print(f"  Rapid short connections, small payloads (login attempts)")
    print(f"{'='*60}")
    for i in range(n_flows):
        s = _connect(dst, dport, sport=None if sport_base is None else sport_base + i)
        if not s:
            continue
        # Simulate a login attempt: send credentials-sized data
        n_pkts = random.randint(2, 5)
        print(f"  Attempt {i+1}/{n_flows}: {n_pkts} small packets")
        for _ in range(n_pkts):
            size = random.randint(20, 120)  # username/password sized
            try:
                s.sendall(os.urandom(size))
            except (BrokenPipeError, ConnectionResetError, OSError):
                break
            time.sleep(random.uniform(0.01, 0.05))
        _close(s)
        # Very rapid reconnection — brute force signature
        time.sleep(random.uniform(0.02, 0.10))


def profile_synflood(dst: str, dport: int, n_flows: int = 30, sport_base: int | None = None) -> None:
    """
    DDoS SYN flood (simulated) — many connections, minimal/no data, instant close.
    Since we complete the handshake (can't send raw SYN), we send 0-2 tiny
    packets and close immediately.  Creates many short flows dominated by
    SYN/FIN flag counts with near-zero duration.
    """
    print(f"\n{'='*60}")
    print(f"  PROFILE: SYN Flood / DDoS  ({n_flows} flows -> {dst}:{dport})")
    print(f"  Rapid connect-close, minimal data")
    print(f"{'='*60}")
    for i in range(n_flows):
        s = _connect(dst, dport, sport=None if sport_base is None else sport_base + i)
        if not s:
            continue
        # 0-2 tiny packets before closing
        n_pkts = random.randint(0, 2)
        if n_pkts > 0:
            for _ in range(n_pkts):
                try:
                    s.sendall(os.urandom(random.randint(1, 10)))
                except (BrokenPipeError, ConnectionResetError, OSError):
                    break
        _close(s)
        if (i + 1) % 10 == 0:
            print(f"  ... {i+1}/{n_flows} connections")
        # Extremely rapid — as fast as the OS will allow
        time.sleep(random.uniform(0, 0.03))


def profile_goldeneye(dst: str, dport: int, n_flows: int = 8, sport_base: int | None = None) -> None:
    """
    DoS GoldenEye — HTTP flood variant.
    Moderate packet count, medium-large payloads, variable timing with
    some bursts and some pauses.
    """
    print(f"\n{'='*60}")
    print(f"  PROFILE: DoS GoldenEye  ({n_flows} flows -> {dst}:{dport})")
    print(f"  Bursty medium-large packets with variable timing")
    print(f"{'='*60}")
    for i in range(n_flows):
        s = _connect(dst, dport, sport=None if sport_base is None else sport_base + i)
        if not s:
            continue
        n_pkts = random.randint(15, 40)
        print(f"  Flow {i+1}/{n_flows}: {n_pkts} packets, bursty timing")
        for k in range(n_pkts):
            size = random.randint(500, 32000)
            try:
                s.sendall(os.urandom(size))
            except (BrokenPipeError, ConnectionResetError, OSError):
                break
            # Bursty: some packets rapid, then a pause
            if k % 5 == 4:
                time.sleep(random.uniform(0.3, 1.0))  # pause every 5th packet
            else:
                time.sleep(random.uniform(0, 0.005))   # burst
        _close(s)
        time.sleep(random.uniform(0.1, 0.3))


def profile_portscan(dst: str, dport: int, n_flows: int = 20, sport_base: int | None = None) -> None:
    """
    Port Scan / Probe — connect to many ports, send minimal data.
    Since we can only connect to the one listening port, we simulate
    the scan pattern: many very short connections with 0-1 packets.
    """
    print(f"\n{'='*60}")
    print(f"  PROFILE: Port Scan / Probe  ({n_flows} flows -> {dst}:{dport})")
    print(f"  Rapid connect-probe-close")
    print(f"{'='*60}")
    for i in range(n_flows):
        s = _connect(dst, dport, sport=None if sport_base is None else sport_base + i)
        if not s:
            continue
        # Port scan: connect, maybe send a tiny probe, close
        if random.random() < 0.7:
            try:
                s.sendall(os.urandom(random.randint(1, 40)))
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
        _close(s)
        if (i + 1) % 10 == 0:
            print(f"  ... {i+1}/{n_flows} ports scanned")
        time.sleep(random.uniform(0.01, 0.05))


# ─────────────────────────────────────────────────────────
#  Profile Registry
# ─────────────────────────────────────────────────────────

PROFILES = {
    'hulk':       ('DoS Hulk — high-volume flood',              profile_hulk),
    'slowloris':  ('DoS Slowloris — slow trickle',              profile_slowloris),
    'bruteforce': ('Brute Force — rapid login attempts',        profile_bruteforce),
    'synflood':   ('DDoS SYN Flood — rapid connect/close',     profile_synflood),
    'goldeneye':  ('DoS GoldenEye — bursty HTTP flood',        profile_goldeneye),
    'portscan':   ('Port Scan / Probe',                         profile_portscan),
}


# ─────────────────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────────────────

def main() -> None:
    profiles_help = '\n'.join(f'  {k:12s}  {desc}' for k, (desc, _) in PROFILES.items())
    p = argparse.ArgumentParser(
        description="Generate attack-pattern TCP traffic for IDS demo",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"Available profiles:\n{profiles_help}\n  {'all':12s}  Run ALL profiles in sequence",
    )
    p.add_argument("--dst", default="127.0.0.1",
                    help="Destination IP (default: 127.0.0.1)")
    p.add_argument("--dport", type=int, default=9999,
                    help="Destination TCP port (default: 9999 — echo server)")
    p.add_argument("--profile", default="all",
                    choices=list(PROFILES.keys()) + ['all'],
                    help="Attack profile to run (default: all)")
    p.add_argument("--flows", type=int, default=0,
                    help="Override default flow count for the profile")
    p.add_argument("--sport-base", type=int, default=None,
                    help="Optional source-port base to tag generated flows")
    args = p.parse_args()

    if args.profile == 'all':
        print(f"\n  Running ALL attack profiles -> {args.dst}:{args.dport}")
        print(f"  This will demonstrate each attack pattern in sequence.\n")
        for name, (desc, fn) in PROFILES.items():
            kwargs = {'dst': args.dst, 'dport': args.dport}
            if args.flows > 0:
                kwargs['n_flows'] = args.flows
            if args.sport_base is not None:
                kwargs['sport_base'] = args.sport_base
            fn(**kwargs)
            print(f"\n  ✓ {name} complete. Pausing 2s before next profile...\n")
            time.sleep(2)
    else:
        desc, fn = PROFILES[args.profile]
        kwargs = {'dst': args.dst, 'dport': args.dport}
        if args.flows > 0:
            kwargs['n_flows'] = args.flows
        if args.sport_base is not None:
            kwargs['sport_base'] = args.sport_base
        fn(**kwargs)

    print(f"\n{'='*60}")
    print(f"  DONE — check the IDS dashboard for classifications!")
    print(f"{'='*60}\n")


if __name__ == "__main__":
    main()
