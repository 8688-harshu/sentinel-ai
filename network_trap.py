import socket
import requests
import json
import time
from datetime import datetime

# Configuration
API_URL = "http://localhost:8000/api/alerts"
TRAP_PORTS = [135, 445, 3389, 8080] # Common attack vectors
HOST = "0.0.0.0"

def report_to_sentinel(ip, port, service):
    payload = {
        "event_type": "Network Intrusion Probe",
        "source_ip": ip,
        "severity": "HIGH",
        "reasoning": f"External probe detected on honey-port {port} ({service}) from LAN device.",
        "snort_id": "999999", # Custom trigger ID
        "timestamp": datetime.utcnow().isoformat()
    }
    try:
        resp = requests.post(API_URL, json=payload, timeout=2)
        if resp.status_code == 202:
            print(f"[!] Alert Sent (202): Probe from {ip} on port {port}")
        else:
            print(f"[?] API Response {resp.status_code}: {resp.text}")
    except Exception as e:
        print(f"[E] Failed to send alert: {e}")

def start_traps():
    listeners = []
    for port in TRAP_PORTS:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((HOST, port))
            s.listen(5)
            s.settimeout(1.0)
            listeners.append((s, port))
            print(f"[*] Trap Active on Port {port}")
        except Exception as e:
            print(f"[!] Error binding to {port}: {e}")

    print("\n[SENTINEL_AI] Waiting for Kali Linux scan...")
    
    try:
        while True:
            for s, port in listeners:
                try:
                    conn, addr = s.accept()
                    ip = addr[0]
                    conn.close()
                    service = {135: "RPC", 445: "SMB", 3389: "RDP", 8080: "HTTP-ALT"}.get(port, "Unknown")
                    report_to_sentinel(ip, port, service)
                except socket.timeout:
                    continue
                except Exception as e:
                    print(f"Error on {port}: {e}")
            time.sleep(0.1)
    except KeyboardInterrupt:
        print("\nShutting down traps.")
        for s, _ in listeners: s.close()

if __name__ == "__main__":
    start_traps()
