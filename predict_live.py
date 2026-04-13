import time
import socket
import pickle
import numpy as np
import threading
from scapy.all import AsyncSniffer
from flow.Flow import Flow
from flow.PacketInfo import PacketInfo
import subprocess

with open('models/model.pkl', 'rb') as f:
    clf = pickle.load(f)

current_flows = {}
lock = threading.Lock()

def on_packet(p):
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

        ident = pkt.getFwdID()
        with lock:
            if ident not in current_flows:
                current_flows[ident] = Flow(pkt)
            else:
                flow = current_flows[ident]
                flow.new(pkt, 'fwd')
                if pkt.getFINFlag() or pkt.getRSTFlag() or pkt.getPSHFlag():
                    # Evaluate on any terminal/push flag just for this fast test
                    features = flow.terminated()[:39]
                    
                    # Clean features
                    row = [np.nan if x in [np.inf, -np.inf] else float(x) for x in features]
                    if np.nan not in row:
                        pred = clf.predict([row])[0]
                        probs = clf.predict_proba([row])[0]
                        conf = max(probs)
                        print(f"  [+] Flow: {pkt.getSrc()}:{pkt.getSrcPort()} -> {pkt.getDest()}:{pkt.getDestPort()}  ==> {pred} ({conf*100:.1f}%)")
                    del current_flows[ident]

    except Exception:
        pass

def main():
    print("==================================================")
    print("      NATIVE MODEL CLASSIFICATION VALIDATION")
    print("==================================================")
    print("\n[*] Loading RF Model... OK")
    print("[*] Starting Packet Sniffer...")

    sniffer = AsyncSniffer(iface='Software Loopback Interface 1', prn=on_packet, store=0)
    sniffer.start()
    time.sleep(1)

    print("\n-------------------------------------------------")
    print("[*] Generating 5 BENIGN flows to local port...")
    print("-------------------------------------------------")
    for _ in range(5):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1)
            s.connect(('127.0.0.1', 8000))
            s.close()
        except:
            pass
        time.sleep(0.5)

    print("\n-------------------------------------------------")
    print("[*] Generating 3 HULK (DoS) flows to local port...")
    print("-------------------------------------------------")
    subprocess.run(['venv310\\Scripts\\python.exe', 'tools/anomaly_traffic.py', '--profile', 'hulk', '--flows', '3'], capture_output=True)

    print("\n[*] Waiting 3 seconds for packets to process...")
    time.sleep(3)
    sniffer.stop()

    print("\n==================================================")
    print("               VALIDATION COMPLETE")
    print("==================================================")

if __name__ == '__main__':
    main()
