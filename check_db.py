import sqlite3
import os

db_path = "sentinel.db"
conn = sqlite3.connect(db_path)
curr = conn.cursor()
print("--- Recent Alerts for 192.168.0.138 ---")
curr.execute("SELECT id, event_type, source_ip, severity, status FROM alerts WHERE source_ip='192.168.0.138' ORDER BY id DESC LIMIT 5;")
rows = curr.fetchall()
for row in rows:
    print(row)

print("\n--- Last 5 Overall Alerts ---")
curr.execute("SELECT id, event_type, source_ip, severity, status FROM alerts ORDER BY id DESC LIMIT 5;")
rows = curr.fetchall()
for row in rows:
    print(row)
conn.close()
