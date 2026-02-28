import sqlite3
import os

DB_PATH = "sentinel.db"

def migrate():
    if not os.path.exists(DB_PATH):
        print("❌ Database not found. Skipping migration.")
        return

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    print("🛠️ Migrating database schema...")
    
    # 1. Add columns to 'alerts'
    alerts_columns = [
        ("is_real", "INTEGER DEFAULT 0"),
        ("source_name", "TEXT"),
        ("demo", "INTEGER DEFAULT 0"),
        ("snort_id", "TEXT"),
        ("system_id", "TEXT DEFAULT 'My_PC'")
    ]
    
    cursor.execute("PRAGMA table_info(alerts)")
    existing_alerts_cols = [row[1] for row in cursor.fetchall()]
    
    for col_name, col_type in alerts_columns:
        if col_name not in existing_alerts_cols:
            print(f"➕ Adding column {col_name} to alerts...")
            cursor.execute(f"ALTER TABLE alerts ADD COLUMN {col_name} {col_type}")

    # 2. Add columns to 'security_logs'
    log_columns = [
        ("system_id", "TEXT DEFAULT 'My_PC'")
    ]
    cursor.execute("PRAGMA table_info(security_logs)")
    existing_log_cols = [row[1] for row in cursor.fetchall()]
    for col_name, col_type in log_columns:
        if col_name not in existing_log_cols:
            print(f"➕ Adding column {col_name} to security_logs...")
            cursor.execute(f"ALTER TABLE security_logs ADD COLUMN {col_name} {col_type}")

    # 3. Add columns to 'forensics'
    cursor.execute("PRAGMA table_info(forensics)")
    existing_forensics_cols = [row[1] for row in cursor.fetchall()]
    if "system_id" not in existing_forensics_cols:
        print("➕ Adding column system_id to forensics...")
        cursor.execute("ALTER TABLE forensics ADD COLUMN system_id TEXT DEFAULT 'My_PC'")

    # 4. Add columns to 'secure_vault'
    cursor.execute("PRAGMA table_info(secure_vault)")
    existing_vault_cols = [row[1] for row in cursor.fetchall()]
    if "system_id" not in existing_vault_cols:
        print("➕ Adding column system_id to secure_vault...")
        cursor.execute("ALTER TABLE secure_vault ADD COLUMN system_id TEXT DEFAULT 'My_PC'")

    # DELETE ALL DEMO DATA
    print("Sweep: Cleaning up old demo data...")
    cursor.execute("DELETE FROM alerts WHERE is_real = 0 OR demo = 1")
    
    conn.commit()
    conn.close()
    print("✅ Migration complete. Distributed SOC fields READY.")

if __name__ == "__main__":
    migrate()
