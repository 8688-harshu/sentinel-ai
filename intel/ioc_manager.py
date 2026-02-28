import logging
import asyncio
import sqlite3
import json
from dataclasses import dataclass
from typing import List, Dict, Any, Optional
from datetime import datetime
from intel.tip import ThreatIntelPlatform, IOCReport

logger = logging.getLogger("IOCManager")

@dataclass
class FeedStats:
    total_iocs: int
    source_counts: Dict[str, int]
    last_update: str

class IOCManager:
    """Class exposing methods to lookup and manage IOCs."""
    
    def __init__(self, db_path="threat_intel.db"):
        self.db_path = db_path
        # Ensure DB is initialized (TIP does execution, but we share usage)
        self.tip = ThreatIntelPlatform(db_path) 
        
    async def lookup(self, value: str, ioc_type: str = "unknown") -> IOCReport:
        """
        Checks local cache first.
        (Future: query real-time APIs if not found)
        """
        # 1. Check Local DB
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute("SELECT * FROM iocs WHERE value = ?", (value,))
            row = cursor.fetchone()
            
            if row:
                # Row mapping: value, ioc_type, malicious, confidence, tags, actors, first, last, sources, raw, updated
                return IOCReport(
                    value=row[0],
                    ioc_type=row[1],
                    malicious=bool(row[2]),
                    confidence=float(row[3]),
                    tags=json.loads(row[4]),
                    threat_actors=json.loads(row[5]),
                    first_seen=row[6],
                    last_seen=row[7],
                    sources=json.loads(row[8]),
                    raw_data=json.loads(row[9])
                )
        
        # 2. Not found -> Fallback
        return IOCReport(
            value=value,
            ioc_type=ioc_type,
            malicious=False,
            confidence=0.0,
            tags=[],
            threat_actors=[],
            first_seen="",
            last_seen="",
            sources=[],
            raw_data={}
        )

    async def bulk_lookup(self, iocs: List[str]) -> Dict[str, IOCReport]:
        """Parallel lookup."""
        if not iocs: return {}
        
        results = {}
        # Batch query
        placeholder = ','.join('?' for _ in iocs)
        
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.execute(f"SELECT * FROM iocs WHERE value IN ({placeholder})", iocs)
                rows = cursor.fetchall()
                
                for row in rows:
                    if not row: continue
                    try:
                        rep = IOCReport(
                            value=row[0],
                            ioc_type=row[1],
                            malicious=bool(row[2]),
                            confidence=float(row[3]),
                            tags=json.loads(row[4]),
                            threat_actors=json.loads(row[5]),
                            first_seen=row[6],
                            last_seen=row[7],
                            sources=json.loads(row[8]),
                            raw_data=json.loads(row[9])
                        )
                        results[rep.value] = rep
                    except:
                        pass
        except Exception as e:
            logger.error(f"Bulk lookup failed: {e}")

        # Fill missing
        for ioc in iocs:
            if ioc not in results:
                results[ioc] = IOCReport(ioc, "unknown", False, 0.0, [], [], "", "", [], {})
                
        return results

    async def add_manual_ioc(self, value: str, ioc_type: str, analyst: str, tags: List[str] = None):
        """Manually add an IOC."""
        tags = tags or []
        now = datetime.utcnow().isoformat()
        
        ioc_dict = {
            "value": value,
            "ioc_type": ioc_type,
            "malicious": True,
            "confidence": 100.0,
            "tags": tags + ["manual"],
            "threat_actors": [],
            "first_seen": now,
            "last_seen": now,
            "sources": [f"analyst:{analyst}"],
            "raw_data": {"added_by": analyst}
        }
        
        # Use TIP's upsert logic
        try:
            await self.tip._bulk_upsert([ioc_dict])
            return True
        except:
            return False

    async def get_feed_stats(self) -> FeedStats:
        try:
            with sqlite3.connect(self.db_path) as conn:
                # Total
                cursor = conn.execute("SELECT count(*) FROM iocs")
                row = cursor.fetchone()
                total = row[0] if row else 0
                
                # Simple approximation for sources (counting rows per source string pattern using LIKE is cleaner than parsing JSON)
                source_map = {}
                feeds = ["Feodo", "URLhaus", "MalwareBazaar", "OTX", "analyst"]
                for f in feeds:
                    c = conn.execute(f"SELECT count(*) FROM iocs WHERE sources LIKE '%{f}%'").fetchone()[0]
                    source_map[f] = c
                
                return FeedStats(total, source_map, datetime.utcnow().isoformat())
        except:
            return FeedStats(0, {}, "")
