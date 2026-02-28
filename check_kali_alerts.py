import sqlite3

db_path = "sentinel.db"
conn = sqlite3.connect(db_path)
curr = conn.cursor()

# Check for honeyport / Kali IP alerts
print("=== HONEYPORT ALERTS FROM 192.168.0.138 (Kali) ===")
curr.execute("""
    SELECT id, timestamp, event_type, source_ip, severity, status 
    FROM alerts 
    WHERE source_ip='192.168.0.138' 
    ORDER BY id DESC 
    LIMIT 20;
""")
rows = curr.fetchall()
if not rows:
    print("  (No alerts found for 192.168.0.138)")
else:
    for row in rows:
        print(f"  ID={row[0]} | {row[1]} | {row[2]} | IP={row[3]} | Sev={row[4]} | Status={row[5]}")

print()
print("=== TOTAL ALERTS BY SEVERITY ===")
curr.execute("""
    SELECT severity, COUNT(*) 
    FROM alerts 
    WHERE source_ip='192.168.0.138'
    GROUP BY severity 
    ORDER BY severity DESC;
""")
for row in curr.fetchall():
    print(f"  Severity {row[0]}: {row[1]} alerts")

print()
print("=== TOTAL ALERTS BY EVENT TYPE (from Kali) ===")
curr.execute("""
    SELECT event_type, COUNT(*) 
    FROM alerts 
    WHERE source_ip='192.168.0.138'
    GROUP BY event_type 
    ORDER BY COUNT(*) DESC;
""")
for row in curr.fetchall():
    print(f"  {row[0]}: {row[1]}")

conn.close()
