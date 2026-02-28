import logging
import asyncio
import aiohttp
import sqlite3
import json
import os
from typing import List, Dict, Any, Optional
from datetime import datetime
from dataclasses import dataclass, field
import hashlib

logger = logging.getLogger("ThreatIntel")

@dataclass
class IOCReport:
    value: str
    ioc_type: str
    malicious: bool
    confidence: float
    tags: List[str]
    threat_actors: List[str]
    first_seen: str
    last_seen: str
    sources: List[str]
    raw_data: Dict[str, Any]

class ThreatIntelPlatform:
    """
    Core TIP logic for fetching and normalizing threat intelligence.
    """
    def __init__(self, db_path="threat_intel.db"):
        self.db_path = db_path
        self._init_db()
        self.session = None
        self._lock = None

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute('''CREATE TABLE IF NOT EXISTS iocs
                            (value TEXT PRIMARY KEY, 
                             ioc_type TEXT, 
                             malicious BOOLEAN, 
                             confidence REAL,
                             tags TEXT,
                             threat_actors TEXT,
                             first_seen TEXT,
                             last_seen TEXT,
                             sources TEXT,
                             raw_data TEXT,
                             last_updated TEXT)''')
            conn.execute("CREATE INDEX IF NOT EXISTS idx_type ON iocs (ioc_type)")

    async def get_session(self):
        if self._lock is None:
            self._lock = asyncio.Lock()
            
        async with self._lock:
            if self.session is None or self.session.closed:
                self.session = aiohttp.ClientSession()
            return self.session


    async def close(self):
        if self.session:
            await self.session.close()

    async def fetch_feodo_tracker(self):
        """Fetches Feodo Tracker C2 IPs (every 1h)."""
        url = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
        try:
            session = await self.get_session()
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                if resp.status == 200:
                    # content_type=None ignores MIME mismatch (server sends text/html)
                    data = await resp.json(content_type=None)
                    if isinstance(data, list):
                        await self._process_feodo(data)
                        logger.info(f"Feodo: fetched {len(data)} raw records")
                        return len(data)
        except Exception as e:
            logger.error(f"Feodo fetch failed: {e}")
        return 0

    async def _process_feodo(self, data: List[Dict]):
        # data is list of dicts
        # { "ip_address": "...", "port": ..., "status": "online", "malware": "QakBot", ... }
        iocs = []
        now = datetime.utcnow().isoformat()
        
        for item in data:
            if item.get("status") != "offline":
                iocs.append({
                    "value": item["ip_address"],
                    "ioc_type": "ip",
                    "malicious": True,
                    "confidence": 95.0, # High confidence for active C2
                    "tags": ["c2", item.get("malware", "unknown")],
                    "threat_actors": [],
                    "first_seen": item.get("first_seen_utc", now),
                    "last_seen": now,
                    "sources": ["Feodo Tracker"],
                    "raw_data": item
                })
        await self._bulk_upsert(iocs)

    async def fetch_urlhaus(self):
        """Fetches URLhaus recent URLs (every 30m)."""
        # CSV is lighter than full JSON export
        url = "https://urlhaus.abuse.ch/downloads/csv_recent/" 
        try:
            session = await self.get_session()
            async with session.get(url) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    count = await self._process_urlhaus_csv(text)
                    return count
        except Exception as e:
            logger.error(f"URLhaus fetch failed: {e}")
        return 0

    async def _process_urlhaus_csv(self, text: str):
        # Skip comments
        lines = [L for L in text.splitlines() if not L.startswith("#")]
        iocs = []
        now = datetime.utcnow().isoformat()
        
        for line in lines:
            if not line.strip(): continue
            parts = line.split('","')
            if len(parts) < 7: continue
            # "id","dateadded","url","url_status","last_online","threat","tags","urlhaus_link","reporter"
            url_val = parts[2].strip('"')
            status  = parts[3].strip('"')
            threat  = parts[5].strip('"')
            tags_str = parts[6].strip('"')
            reporter = parts[8].strip('"') if len(parts) > 8 else "unknown"
            
            if status == "online" and url_val:
                iocs.append({
                    "value": url_val,
                    "ioc_type": "url",
                    "malicious": True,
                    "confidence": 90.0,
                    "tags": [t for t in tags_str.split(',') + [threat] if t],
                    "threat_actors": [],
                    "first_seen": parts[1].strip('"'),
                    "last_seen": now,
                    "sources": ["URLhaus"],
                    "raw_data": {"reporter": reporter}
                })
        await self._bulk_upsert(iocs)
        return len(iocs)

    async def fetch_malware_bazaar(self):
        """Fetches recent malware hashes (every 2h)."""
        # Use query 'time' for recent additions, or specific tags?
        # Standard free API has rate limits. They offer daily dumps.
        # Let's search recent additions (last 100).
        url = "https://mb-api.abuse.ch/api/v1/"
        data = {"query": "get_recent", "selector": "time"} # last 60 mins by default
        
        try:
            session = await self.get_session()
            async with session.post(url, data=data) as resp:
                if resp.status == 200:
                    json_resp = await resp.json()
                    if json_resp.get("query_status") == "ok":
                        data = json_resp.get("data", [])
                        await self._process_mb(data)
                        return len(data)
        except Exception as e:
            logger.error(f"MalwareBazaar fetch failed: {e}")
        return 0

    async def _process_mb(self, data: List[Dict]):
        iocs = []
        now = datetime.utcnow().isoformat()
        for item in data:
            hashes = [item.get("sha256_hash"), item.get("md5_hash")]
            tags = [t for t in (item.get("tags") or []) if t]  # strip Nones
            file_type = item.get("file_type", "unknown")
            
            for h in hashes:
                if h:
                    iocs.append({
                        "value": h,
                        "ioc_type": "hash",
                        "malicious": True,
                        "confidence": 85.0,
                        "tags": tags + ([file_type] if file_type else []),
                        "threat_actors": [],
                        "first_seen": item.get("first_seen", now),
                        "last_seen": now,
                        "sources": ["MalwareBazaar"],
                        "raw_data": {k: v for k, v in item.items() if v is not None}
                    })
        await self._bulk_upsert(iocs)

    async def fetch_otx(self):
        """Fetches subscribed pulses from AlienVault OTX (every 6h)."""
        # Using a public OTX API key is generally needed. Assuming env var.
        api_key = os.getenv("OTX_API_KEY")
        if not api_key:
            logger.info("OTX_API_KEY not found. Skipping AlienVault fetch.")
            return 0
            
        url = "https://otx.alienvault.com/api/v1/pulses/subscribed"
        headers = {"X-OTX-API-KEY": api_key}
        
        try:
            session = await self.get_session()
            async with session.get(url, headers=headers) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    results = data.get("results", [])
                    await self._process_otx(results)
                    return len(results)
        except Exception as e:
            logger.error(f"OTX fetch failed: {e}")
        return 0

    async def _process_otx(self, pulses: List[Dict]):
        iocs = []
        now = datetime.utcnow().isoformat()
        
        for pulse in pulses:
            pulse_name = pulse.get("name")
            tags = pulse.get("tags", [])
            indicators = pulse.get("indicators", []) # Often empty in list endpoint, need details?
            # Actually /pulses/subscribed returns meta. Need to drill down or separate endpoint? 
            # Or use /pulses/subscribed?limit=...&modified_since=...
            # For this demo, let's assume indicators are present or we fetch limited set.
            # OTX indicators structure: { "indicator": "...", "type": "IPv4", ... }
            
            for ind in indicators:
                itype = ind.get("type")
                norm_type = "unknown"
                if "IPv" in itype: norm_type = "ip"
                elif "domain" in itype.lower(): norm_type = "domain"
                elif "Hash" in itype: norm_type = "hash"
                elif "URL" in itype: norm_type = "url"
                
                iocs.append({
                    "value": ind.get("indicator"),
                    "ioc_type": norm_type,
                    "malicious": True,
                    "confidence": 70.0, # OTX varies
                    "tags": tags + [pulse_name],
                    "threat_actors": pulse.get("adversary", ""),
                    "first_seen": pulse.get("created"),
                    "last_seen": now,
                    "sources": ["AlienVault OTX"],
                    "raw_data": {"pulse_id": pulse.get("id")}
                })
        await self._bulk_upsert(iocs)

    async def _bulk_upsert(self, iocs: List[Dict]):
        if not iocs: return
        
        with sqlite3.connect(self.db_path) as conn:
            # batch in chunks of 500
            for i in range(0, len(iocs), 500):
                chunk = iocs[i:i+500]
                data_tuples = []
                for x in chunk:
                    # Convert lists/dicts to json str
                    data_tuples.append((
                        x["value"], x["ioc_type"], x["malicious"], x["confidence"],
                        json.dumps(x["tags"]), json.dumps(x["threat_actors"]),
                        x["first_seen"], x["last_seen"], json.dumps(x["sources"]),
                        json.dumps(x["raw_data"]), x["last_seen"]
                    ))
                
                # Upsert Logic: specific to SQLite
                # JSON array concat is hard in pure SQLite without extension.
                # We update sources to the latest seen source.
                conn.executemany('''
                    INSERT INTO iocs (
                        value, ioc_type, malicious, confidence, 
                        tags, threat_actors, first_seen, last_seen, 
                        sources, raw_data, last_updated
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(value) DO UPDATE SET
                        last_seen = excluded.last_seen,
                        confidence = CASE WHEN excluded.confidence > iocs.confidence THEN excluded.confidence ELSE iocs.confidence END,
                        sources = excluded.sources,
                        last_updated = excluded.last_updated
                ''', data_tuples)
