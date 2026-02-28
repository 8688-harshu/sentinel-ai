import sqlite3
import os

db_path = 'sentinel.db'
if not os.path.exists(db_path):
    print(f"Database {db_path} not found.")
else:
    conn = sqlite3.connect(db_path)
    curr = conn.cursor()
    curr.execute("SELECT id, timestamp, event_type, reasoning FROM alerts WHERE source_name = 'Gmail Inbox' ORDER BY timestamp DESC LIMIT 5")
    rows = curr.fetchall()
    print(f"Total Email Alerts Found: {len(rows)}")
    for row in rows:
        print(f"ID: {row[0]} | Time: {row[1]} | Type: {row[2]}")
        print(f"Reasoning: {row[3]}")
        print("-" * 50)
    conn.close()
