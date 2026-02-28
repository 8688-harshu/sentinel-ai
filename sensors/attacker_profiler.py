import sqlite3
import logging
import json
import httpx
import asyncio
from datetime import datetime
from dataclasses import dataclass, field
from typing import Dict, Any, List, Optional

logger = logging.getLogger("AttackerProfiler")

@dataclass
class AttackerProfile:
    ip: str
    asn: str
    country: str
    tool_fingerprint: str
    threat_score: float
    attack_phase: str
    first_seen: str
    last_seen: str
    interaction_count: int

class AttackerProfiler:
    """
    Builds dossiers on attackers who touch honeytokens.
    """
    def __init__(self, db_path="attacker_profiles.db"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            # Check if table exists
            cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='profiles'")
            if not cursor.fetchone():
                conn.execute('''CREATE TABLE profiles
                                (ip TEXT PRIMARY KEY, 
                                 asn TEXT,
                                 country TEXT,
                                 tool_fingerprint TEXT, 
                                 threat_score REAL,
                                 attack_phase TEXT,
                                 first_seen TEXT,
                                 last_seen TEXT,
                                 interaction_count INTEGER,
                                 history_json TEXT)''')

    async def analyze_honey_event(self, event: Dict[str, Any]):
        """
        Triggered when a honeytoken is accessed.
        Updates attacker profile.
        """
        attacker_ip = event.get("source_ip")
        if not attacker_ip or attacker_ip == "unknown": return
        
        # 1. Gather Context (Async)
        try:
            geo_info = await self._get_geo_ip(attacker_ip)
        except Exception as e:
            logger.warning(f"GeoIP Failed: {e}")
            geo_info = {}
            
        tool_sig = self._fingerprint_tool(event)
        
        # 2. Update DB
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.execute("SELECT * FROM profiles WHERE ip = ?", (attacker_ip,))
                row = cursor.fetchone()
                
                ts_now = datetime.utcnow().isoformat()
                
                if row:
                    # Update existing
                    current_score = row[4]
                    count = row[8] + 1
                    try:
                        history = json.loads(row[9])
                    except:
                        history = []
                        
                    history.append({"ts": ts_now, "event": event.get("event_type", "unknown")})
                    
                    # Escalation Logic
                    new_score = min(100.0, current_score + 10.0) # +10 per hit
                    new_phase = self._estimate_phase(history)
                    
                    conn.execute('''UPDATE profiles SET 
                                    last_seen = ?, 
                                    interaction_count = ?, 
                                    threat_score = ?,
                                    attack_phase = ?,
                                    history_json = ?
                                    WHERE ip = ?''', 
                                 (ts_now, count, new_score, new_phase, json.dumps(history), attacker_ip))
                    logger.warning(f"Updated Profile for {attacker_ip}: Score {new_score}, Phase {new_phase}")
                    
                else:
                    # Create New
                    history = [{"ts": ts_now, "event": event.get("event_type", "unknown")}]
                    conn.execute("INSERT INTO profiles VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                 (attacker_ip, 
                                  geo_info.get("isp", "Unknown ASN"), 
                                  geo_info.get("country", "Unknown"), 
                                  tool_sig, 
                                  30.0, # Initial Score
                                  "Reconnaissance", 
                                  ts_now, ts_now, 1, 
                                  json.dumps(history)))
                    logger.warning(f"Created New Profile for {attacker_ip} ({geo_info.get('country', 'Unknown')})")
        except Exception as e:
            logger.error(f"Failed to update profile DB: {e}")

    async def _get_geo_ip(self, ip: str) -> Dict[str, str]:
        """Queries ip-api.com (Rate limited 45/min)."""
        if ip.startswith(("10.", "192.", "172.", "127.")):
            return {"country": "LAN", "isp": "Internal Network"}
            
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(f"http://ip-api.com/json/{ip}", timeout=3.0)
                if resp.status_code == 200:
                    return resp.json()
        except:
            return {}
        return {}

    def _fingerprint_tool(self, event: Dict) -> str:
        """Guess tool from UA or pattern."""
        ua = str(event.get("user_agent", "")).lower()
        if "nmap" in ua: return "Nmap"
        if "sqlmap" in ua: return "SQLMap"
        if "curl" in ua or "python" in ua: return "Script"
        if "mozilla" in ua: return "Browser"
        return "Unknown"

    def _estimate_phase(self, history: List[Dict]) -> str:
        """Recon -> Initial -> Lateral -> Exfil logic."""
        events = [str(h.get("event", "")) for h in history]
        if any("HoneyDatabase" in e for e in events) or any("HoneyFile" in e for e in events):
            return "Exfiltration"
        if any("HoneyUser" in e for e in events) or any("HoneySSH" in e for e in events):
            return "Lateral Movement"
        if len(events) > 3:
            return "Initial Access"
    def get_all_profiles(self) -> List[Dict[str, Any]]:
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute("SELECT * FROM profiles ORDER BY threat_score DESC")
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to fetch profiles: {e}")
            return []
