"""Query SentinelAI DB with proper decryption of source_ip and raw_log."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from api.db import SessionLocal, Alert

session = SessionLocal()

print("=== LAST 20 ALERTS (decrypted) ===")
alerts = session.query(Alert).order_by(Alert.id.desc()).limit(30).all()
kali_count = 0
for a in alerts:
    marker = ""
    if a.source_ip == "192.168.0.138":
        marker = " 🔴 KALI"
        kali_count += 1
    print(f"  ID={a.id} | {a.timestamp} | {a.event_type} | IP={a.source_ip} | Sev={a.severity} | Status={a.status}{marker}")

print()
print(f"=== KALI ALERTS (192.168.0.138) in last 30: {kali_count} ===")

print()
print("=== ALL ALERTS FROM 192.168.0.138 ===")
all_alerts = session.query(Alert).order_by(Alert.id.desc()).all()
kali_alerts = [a for a in all_alerts if a.source_ip == "192.168.0.138"]
print(f"  Total: {len(kali_alerts)}")
for a in kali_alerts[:20]:
    print(f"  ID={a.id} | {a.timestamp} | {a.event_type} | Sev={a.severity} | Status={a.status}")

print()
print("=== SEVERITY BREAKDOWN (Kali) ===")
sev_count = {}
for a in kali_alerts:
    sev_count[a.severity] = sev_count.get(a.severity, 0) + 1
for sev in sorted(sev_count.keys(), reverse=True):
    print(f"  Severity {sev}: {sev_count[sev]} alerts")

session.close()
