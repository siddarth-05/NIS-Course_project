#!/usr/bin/env python3
"""
Parse output_logs.csv and print a clean ASCII IDS test report.
Usage: python show_report.py [benign_count]
  benign_count = how many flows at the start were benign (default: auto-detect)
"""
import re, sys
from pathlib import Path

LOG = Path(__file__).parent / 'output_logs.csv'
BENIGN_SENT = int(sys.argv[1]) if len(sys.argv) > 1 else None  # None = auto

def read_log():
    """Parse output_logs.csv, tolerating blank lines and HTML content."""
    text = LOG.read_text(errors='replace')
    # Normalise every variant of newline (including \r\r\n used by Windows csv)
    text = text.replace('\r\r\n', '\n').replace('\r\n', '\n').replace('\r', '\n')
    # Keep only non-blank lines
    lines = [l.rstrip() for l in text.splitlines() if l.strip()]

    flows = []
    i = 0
    while i < len(lines):
        line = lines[i]

        if not line.startswith('Flow #'):
            i += 1
            continue

        flow = {'flow_id': line.strip()}
        i += 1

        # Flow info row
        if i < len(lines) and lines[i].startswith('Flow info:'):
            raw = lines[i]
            # Strip HTML tags
            clean = re.sub(r'<[^>]+>', '', raw)
            # Remove escaped double-quotes used by CSV writer (doubled "")
            clean = clean.replace('""', '')
            # Split on comma
            parts = [p.strip().strip('"') for p in clean.split(',')]
            # parts: [0]='Flow info:' [1]=src [2]=sport [3]=dst [4]=dport [5]=proto
            flow['src']   = parts[1] if len(parts) > 1 else '?'
            flow['sport'] = parts[2] if len(parts) > 2 else '?'
            flow['dst']   = parts[3] if len(parts) > 3 else '?'
            flow['dport'] = parts[4] if len(parts) > 4 else '?'
            i += 1

        # Flow features row (skip)
        if i < len(lines) and lines[i].startswith('Flow features:'):
            i += 1

        # Prediction row
        if i < len(lines) and lines[i].startswith('Prediction:'):
            parts = lines[i].split(',')
            flow['label'] = parts[1].strip() if len(parts) > 1 else '?'
            try:
                flow['conf'] = float(parts[2].strip()) if len(parts) > 2 else 0.0
            except ValueError:
                flow['conf'] = 0.0
            i += 1

        # skip separator dashes
        while i < len(lines) and lines[i].startswith('---'):
            i += 1

        if 'label' in flow:
            flows.append(flow)

    return flows


def run():
    if not LOG.exists():
        print(f"[ERROR] {LOG} not found.")
        sys.exit(1)

    flows = read_log()
    if not flows:
        print("[ERROR] No flows parsed from output_logs.csv.")
        sys.exit(1)

    n = len(flows)

    # Auto-detect benign boundary: first index where label != 'Benign'
    if BENIGN_SENT is None:
        benign_count = n
        for idx, fl in enumerate(flows):
            if fl.get('label', 'Benign') != 'Benign':
                benign_count = idx
                break
    else:
        benign_count = BENIGN_SENT

    SEP = '-' * 80
    print()
    print('=' * 80)
    print('  IDS FULL END-TO-END TEST REPORT')
    print('=' * 80)
    print(f"  Log file  : {LOG.name}")
    print(f"  Flows     : {n} total  |  {benign_count} benign (expected)  |  {n-benign_count} attack (expected)")
    print(SEP)
    print(f"  {'#':<5} {'Src IP':>15}:{'SPort':<7} {'Dst IP':>15}:{'DPort':<7} {'Label':<18} {'Conf%':>6}  Result")
    print(SEP)

    tp = fp = tn = fn = 0
    for idx, fl in enumerate(flows):
        is_attack = idx >= benign_count
        label     = fl.get('label', '?')
        conf      = fl.get('conf', 0.0)
        is_benign = (label == 'Benign')

        if is_attack:
            if not is_benign: result = 'TP [OK]';  tp += 1
            else:              result = 'FN [!!]';  fn += 1
        else:
            if is_benign:      result = 'TN [OK]';  tn += 1
            else:              result = 'FP [!!]';  fp += 1

        src   = (fl.get('src',   '?') or '?').strip()[:15]
        dst   = (fl.get('dst',   '?') or '?').strip()[:15]
        sport = (fl.get('sport', '?') or '?').strip()[:7]
        dport = (fl.get('dport', '?') or '?').strip()[:7]

        print(f"  {idx+1:<5} {src:>15}:{sport:<7} {dst:>15}:{dport:<7} {label:<18} {conf*100:>5.1f}%  {result}")

    print(SEP)
    total = tp + fp + tn + fn
    prec  = tp / (tp + fp) if (tp + fp) else None
    rec   = tp / (tp + fn) if (tp + fn) else None
    acc   = (tp + tn) / total if total else None

    print()
    print('  CONFUSION MATRIX')
    print(f"    True  Positives  (attack -> attack):  {tp:3d}   <- correctly detected attacks")
    print(f"    True  Negatives  (benign -> benign):  {tn:3d}   <- correctly allowed benign")
    print(f"    False Positives  (benign -> attack):  {fp:3d}   {'<-- FALSE ALARMS' if fp else '(none - good!)'}")
    print(f"    False Negatives  (attack -> benign):  {fn:3d}   {'<-- MISSED ATTACKS' if fn else '(none - good!)'}")
    print()
    print(f"    Precision : {prec*100:6.1f}%" if prec is not None else "    Precision : N/A")
    print(f"    Recall    : {rec*100:6.1f}%"  if rec  is not None else "    Recall    : N/A")
    print(f"    Accuracy  : {acc*100:6.1f}%"  if acc  is not None else "    Accuracy  : N/A")
    print()
    print('=' * 80)

    all_ok = (fn == 0 and fp == 0 and tp > 0 and tn > 0)
    if all_ok:
        verdict = '[PASS] PERFECT - zero false positives, zero false negatives!'
    elif fn == 0 and tp > 0 and fp == 0:
        verdict = '[PASS] All attacks detected, no false alarms!'
    elif fn == 0 and fp > 0:
        verdict = f'[PARTIAL] All {tp} attacks detected BUT {fp} false alarm(s) on benign flows.'
    elif fp == 0 and fn > 0:
        verdict = f'[PARTIAL] No false alarms BUT {fn} attack(s) missed (false negatives).'
    else:
        verdict = f'[FAIL] {fn} FN  +  {fp} FP'

    print(f'  VERDICT: {verdict}')
    print('=' * 80)
    print()

if __name__ == '__main__':
    run()
