import sqlite3
import json
import logging
import time
from datetime import datetime
from typing import Dict, List, Optional

logger = logging.getLogger("UEBAAnalyzer")

class UEBAAnalyzer:
    def __init__(self, db_path: str = "ueba.db"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS entity_baselines (
                entity_id TEXT PRIMARY KEY,
                entity_type TEXT,
                normal_hours TEXT,
                normal_days TEXT,
                avg_bytes_per_day REAL,
                known_ips TEXT,
                normal_processes TEXT,
                observation_days INTEGER,
                created_at TEXT,
                updated_at TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS behavior_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entity_id TEXT,
                event_type TEXT,
                timestamp TEXT,
                anomaly_score REAL,
                features TEXT
            )
        """)
        conn.commit()
        conn.close()

    async def analyze(self, event: dict) -> dict:
        entity_id = event.get("source_ip") or event.get("user") or "unknown"
        ts = event.get("timestamp")
        try:
            event_time = datetime.fromisoformat(ts) if ts else datetime.now()
        except:
            event_time = datetime.now()
        
        baseline = self._get_baseline(entity_id)
        if not baseline:
            self._create_initial_baseline(entity_id, "ip" if "source_ip" in event else "user")
            return {"ueba_anomaly_score": 0, "reason": "New entity, establishing baseline"}

        score = 0
        reasons = []

        hour = event_time.hour
        normal_hours = json.loads(baseline.get("normal_hours", "[]"))
        if normal_hours and hour not in normal_hours:
            score += 30
            reasons.append(f"Activity at unusual hour: {hour}")

        known_ips = json.loads(baseline.get("known_ips", "[]"))
        if event.get("source_ip") and event["source_ip"] not in known_ips:
            score += 20
            reasons.append(f"New source IP for entity: {event['source_ip']}")

        self._update_baseline(entity_id, hour, event.get("source_ip"))
        return {
            "ueba_anomaly_score": min(100, score),
            "reasons": reasons,
            "observation_days": baseline.get("observation_days", 0)
        }

    def _get_baseline(self, entity_id: str) -> Optional[dict]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        res = conn.execute("SELECT * FROM entity_baselines WHERE entity_id = ?", (entity_id,)).fetchone()
        conn.close()
        return dict(res) if res else None

    def _create_initial_baseline(self, entity_id: str, entity_type: str):
        conn = sqlite3.connect(self.db_path)
        now = datetime.now().isoformat()
        conn.execute("""
            INSERT INTO entity_baselines (entity_id, entity_type, normal_hours, normal_days, known_ips, observation_days, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (entity_id, entity_type, "[]", "[]", "[]", 1, now, now))
        conn.commit()
        conn.close()

    def _update_baseline(self, entity_id: str, hour: int, ip: Optional[str]):
        conn = sqlite3.connect(self.db_path)
        res = conn.execute("SELECT normal_hours, known_ips, observation_days FROM entity_baselines WHERE entity_id = ?", (entity_id,)).fetchone()
        if res:
            hours = set(json.loads(res[0]))
            ips = set(json.loads(res[1]))
            hours.add(hour)
            if ip: ips.add(ip)
            conn.execute("""
                UPDATE entity_baselines 
                SET normal_hours = ?, known_ips = ?, updated_at = ?
                WHERE entity_id = ?
            """, (json.dumps(list(hours)), json.dumps(list(ips)), datetime.now().isoformat(), entity_id))
            conn.commit()
        conn.close()
