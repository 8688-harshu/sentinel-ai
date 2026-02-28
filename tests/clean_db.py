import sqlite3
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
db_path = os.path.join(ROOT, "sentinel.db")

print(f"Cleaning database: {db_path}")

try:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute("UPDATE alerts SET status = 'NEW' WHERE status NOT IN ('NEW', 'INVESTIGATING', 'RESOLVED')")
    count = cursor.rowcount
    conn.commit()
    conn.close()
    print(f"✅ Success: Updated {count} alerts with invalid status.")
except Exception as e:
    print(f"❌ Error: {e}")
