import sqlite3

db_path = "sentinel.db"
conn = sqlite3.connect(db_path)
curr = conn.cursor()

print("=== ALL TABLES IN sentinel.db ===")
curr.execute("SELECT name FROM sqlite_master WHERE type='table';")
for row in curr.fetchall():
    print(f"  {row[0]}")

print()
print("=== COLUMNS IN alerts TABLE ===")
curr.execute("PRAGMA table_info(alerts);")
for row in curr.fetchall():
    print(f"  {row}")

print()
print("=== LAST 10 ALERTS (any IP) ===")
curr.execute("SELECT id, timestamp, event_type, source_ip, severity, status FROM alerts ORDER BY id DESC LIMIT 10;")
rows = curr.fetchall()
for row in rows:
    print(f"  ID={row[0]} | {row[1]} | {row[2]} | IP={row[3]} | Sev={row[4]} | Status={row[5]}")

print()
print("=== ALL UNIQUE SOURCE IPs ===")
curr.execute("SELECT DISTINCT source_ip FROM alerts ORDER BY source_ip LIMIT 30;")
for row in curr.fetchall():
    print(f"  {row[0]}")

print()
print("=== TOTAL ALERT COUNT ===")
curr.execute("SELECT COUNT(*) FROM alerts;")
print(f"  {curr.fetchone()[0]}")

conn.close()
