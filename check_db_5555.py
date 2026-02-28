import sqlite3
db_path = "sentinel.db"
conn = sqlite3.connect(db_path)
curr = conn.cursor()
curr.execute("SELECT id, event_type, source_ip FROM alerts WHERE source_ip='5.5.5.5' ORDER BY id DESC LIMIT 5;")
rows = curr.fetchall()
for row in rows:
    print(row)
conn.close()
