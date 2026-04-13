import subprocess
import time
import socket
import random
import os
import sys
from pathlib import Path

PROJECT = Path(__file__).parent
VENV_PY = PROJECT / 'venv310' / 'Scripts' / 'python.exe'
if not VENV_PY.exists():
    VENV_PY = Path(sys.executable)

def send_benign(port=9999, n=5):
    requests = [
        b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /style.css HTTP/1.1\r\nHost: localhost\r\n\r\n"
    ]
    print(f"[*] Sending {n} Benign flows...")
    for _ in range(n):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect(('127.0.0.1', port))
            s.sendall(random.choice(requests))
            time.sleep(0.5)
            s.close()
        except:
            pass

def main():
    log_file = "output_logs.csv"
    if os.path.exists(log_file):
        os.remove(log_file)
        print(f"[*] Cleared old {log_file}")

    print("[*] Starting application.py in background...")
    # Start the application
    app_proc = subprocess.Popen([str(VENV_PY), 'application.py'], cwd=str(PROJECT))
    time.sleep(5) # Wait for web server and model to load

    print("[*] Triggering packet capture by simulating web dashboard connection...")
    try:
        import socketio # uses python-socketio client
        sio = socketio.Client()
        sio.connect('http://127.0.0.1:5000', namespaces=['/test'])
        time.sleep(2)
        print("[*] Socket connection established, sniffing started on port 5000.")
    except Exception as e:
        print("[!] SocketIO client failed (dashboard trigger). Opening in web browser instead...")
        import webbrowser
        webbrowser.open('http://127.0.0.1:5000/')
        time.sleep(5)

    print("\n-------------------------------------------------")
    send_benign(n=5)
    print("[*] Waiting 5 seconds for flows to terminate and classify...")
    time.sleep(5)

    print("\n-------------------------------------------------")
    print("[*] Sending 3 Malicious flows (Hulk DoS profile)...")
    subprocess.run([str(VENV_PY), 'tools/anomaly_traffic.py', '--profile', 'hulk', '--flows', '3'], cwd=str(PROJECT))
    
    print("[*] Waiting 5 seconds for flows to terminate and classify...")
    time.sleep(5)

    print("\n[*] Terminating application.py...")
    app_proc.terminate()
    app_proc.wait()

    print("\n=================================================")
    print("            MODEL VALIDATION RESULTS             ")
    print("=================================================")
    if not os.path.exists(log_file):
        print("[!] No output_logs.csv found!")
        return

    skipped = 0
    classified = 0

    # Parse and display results nicely
    with open(log_file, "r") as f:
        lines = [line.strip() for line in f.readlines() if line.strip()]
        
    for i in range(len(lines)):
        if lines[i].startswith("Skipped:"):
            skipped += 1
        if lines[i].startswith("Flow info:"):
            info = lines[i].split(",", 1)[1].replace('"', '')
            pred_line = lines[i+2] if i+2 < len(lines) else "Prediction:Unknown,0.0"
            pred_parts = pred_line.split(",")
            label = pred_parts[1] if len(pred_parts) > 1 else "Unknown"
            conf = pred_parts[2] if len(pred_parts) > 2 else "0.0"
            
            try:
                conf = f"{float(conf)*100:.1f}%"
            except:
                pass
                
            print(f" {info[:60]:<62} -> {label:<15} (Confidence: {conf})")
            classified += 1
    print(f"\n Classified flows: {classified}")
    print(f" Skipped low-evidence/background flows: {skipped}")
    print("=================================================\n")

if __name__ == '__main__':
    main()
