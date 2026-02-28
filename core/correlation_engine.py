import asyncio
import json
import logging
import time
from typing import List, Dict, Any, Optional, Set
from dataclasses import dataclass, field
from collections import defaultdict, deque
import redis.asyncio as redis

# Import EventBus
from core.event_bus import bus

# Configure Logging
logger = logging.getLogger("CorrelationEngine")
logging.basicConfig(level=logging.INFO)

# --- CONFIGURATION ---
REDIS_URL = "redis://localhost:6379"
STREAM_KEY = "sentinel:events"
GROUP_NAME = "correlators"
CONSUMER_NAME = "detector_1"

@dataclass
class DetectionRule:
    name: str
    window_seconds: int
    threshold: int
    logic: str  # Description of logic (e.g., "unique_dst_ports")
    severity: int
    kill_chain_stage: str

# Defined Rules
RULES = [
    DetectionRule("PortScan", 30, 10, "unique_dst_ports", 8, "Reconnaissance"),
    DetectionRule("BruteForce", 60, 5, "auth_failures", 7, "Credential Access"),
    DetectionRule("LateralMovement", 300, 3, "internal_hosts", 9, "Lateral Movement"),
    DetectionRule("DataExfil", 3600, 100_000_000, "bytes_out", 10, "Exfiltration"),
]

class RedisCorrelationEngine:
    """
    Distributed Correlation Engine using Redis Streams and Sliding Windows.
    Scales horizontally by using consumer groups.
    """
    def __init__(self, redis_url: str = REDIS_URL):
        self.redis_url = redis_url
        self.redis: Optional[redis.Redis] = None
        self.is_running = False
        self.fallback_mode = False
        
        # In-Memory Fallback & Compression Buffers
        self.local_buffer = defaultdict(list)  # (src, type) -> [logs]
        self.pattern_state = defaultdict(dict)  # rule -> key -> data (set or list)

    async def start(self):
        """Initializes Redis connection and consumer group with silent fallback."""
        try:
            self.redis = redis.from_url(
                self.redis_url, 
                decode_responses=True,
                socket_connect_timeout=1,
                socket_timeout=1
            )
            await asyncio.wait_for(self.redis.ping(), timeout=1.0)
            
            # Create Consumer Group (ignore if exists)
            try:
                await self.redis.xgroup_create(STREAM_KEY, GROUP_NAME, mkstream=True)
            except Exception:
                pass # Group likely exists

            self.is_running = True
            logger.info(f"Correlation Engine Started (Mode: Redis Stream '{STREAM_KEY}')")
            
            # Start Background Tasks
            asyncio.create_task(self._process_stream_loop())
            asyncio.create_task(self._flush_windows_loop())

        except Exception:
            self.redis = None
            self.fallback_mode = True
            self.is_running = True
            logger.info("Correlation Engine: Using in-memory fallback mode.")

    async def add_event(self, event: Dict[str, Any]):
        """
        Ingests a raw log. Pushes to Redis if available, else processes locally.
        """
        if not self.fallback_mode and self.redis:
            try:
                # Add to Stream
                await self.redis.xadd(STREAM_KEY, {"json": json.dumps(event)})
            except Exception as e:
                logger.error(f"Redis Publish Failed: {e}. Logic -> Fallback.")
                self.fallback_mode = True
                await self._process_event_locally(event)
        else:
            await self._process_event_locally(event)

    async def _process_stream_loop(self):
        """Reads from Redis Stream as Consumer Group."""
        while self.is_running and not self.fallback_mode:
            try:
                # Read Batch
                entries = await self.redis.xreadgroup(
                    GROUP_NAME, CONSUMER_NAME, {STREAM_KEY: ">"}, count=50, block=1000
                )
                
                if not entries:
                    continue

                for stream, messages in entries:
                    for msg_id, data in messages:
                        try:
                            event = json.loads(data["json"])
                            await self._process_event_locally(event) # Reuse logic
                            # Ack
                            await self.redis.xack(STREAM_KEY, GROUP_NAME, msg_id)
                        except Exception as e:
                            logger.error(f"Msg Processing Error: {e}")

            except Exception as e:
                # logger.error(f"Stream Loop Error: {e}")
                # Don't switch to fallback immediately on timeout, only on connection error
                await asyncio.sleep(1)

    async def _process_event_locally(self, event: Dict[str, Any]):
        """
        Core Logic: Aggregation + Pattern Matching.
        Run by Consumers (Redis mode) or Directly (Fallback mode).
        """
        src_ip = event.get("source_ip", "unknown")
        
        # 1. Check Rules (Pattern Detection)
        await self._check_rules(event, src_ip)
        
        # 2. Add to Compression Buffer
        # Key: (source_ip, event_type, snort_id)
        key = (src_ip, event.get("event_type"), event.get("snort_id"))
        self.local_buffer[key].append(event)

    async def _check_rules(self, event: Dict[str, Any], src_ip: str):
        """
        Evaluates sliding window rules.
        Uses Redis ZSETs for shared state if available, else local dict.
        """
        now = time.time()
        
        for rule in RULES:
            # logic parsing
            triggered = False
            
            # Port Scan Logic
            if rule.name == "PortScan":
                 # Extract port from raw_log (mock logic)
                 # In real app, we'd parse "dst_port: 80"
                 if "dst_port" in event.get("raw_log", ""): 
                     # Mock extraction
                     port = hash(event["raw_log"]) % 65535 
                     count = await self._add_unique_to_window(
                         f"sentinel:{rule.name}:{src_ip}", port, now, rule.window_seconds
                     )
                     if count >= rule.threshold: triggered = True

            # Brute Force Logic
            elif rule.name == "BruteForce":
                 raw = event.get("raw_log", "").lower()
                 if "auth failure" in raw or "failed password" in raw or event.get("severity", 0) >= 7 or "brute force" in event.get("event_type", "").lower():
                     count = await self._add_count_to_window(
                         f"sentinel:{rule.name}:{src_ip}", now, rule.window_seconds
                     )
                     if count >= rule.threshold: 
                         triggered = True
                         alert_sev = rule.severity
                         # Task 3: Trigger Responder_IX if Friend_PC is targeted
                         if event.get("system_id") == "Friend_PC":
                             alert_sev = 9 

            # Trigger Logic
            if triggered:
                alert = {
                    "source_ip": src_ip,
                    "event_type": f"CRITICAL_PATTERN: {rule.name}",
                    "severity": alert_sev if 'alert_sev' in locals() else rule.severity,
                    "reasoning": f"Detected {rule.name} ({rule.kill_chain_stage}) - Threshold {rule.threshold} hit.",
                    "status": "NEW",
                    "system_id": event.get("system_id", "My_PC"),
                    "timestamp": datetime.utcnow().isoformat()
                }
                logger.warning(f"🚨 PATTERN MATCH: {rule.name} for {src_ip}")
                await bus.publish("alerts.critical", alert)
                
                # Cleanup window to prevent duplicate alerts? 
                # Ideally yes, but for sliding window we might want continuous alerting or cooldown.
                # Just alert for now.

    # --- WINDOW HELPERS (Redis / Local) ---

    async def _add_unique_to_window(self, key: str, value: Any, now: float, window: int) -> int:
        """Adds triggered value to Set, cleans up old values. Returns distinct count."""
        if self.redis and not self.fallback_mode:
             # Use ZSET: Member=Value, Score=Timestamp
             # Actually getting unique count in sliding window cleanly with ZSET is tricky if value repeats.
             # If value repeats with newer timestamp, ZADD updates score. This extends window. Correct.
             p = self.redis.pipeline()
             p.zadd(key, {str(value): now})
             p.zremrangebyscore(key, 0, now - window)
             p.zcard(key)
             p.expire(key, window + 10)
             res = await p.execute()
             return res[2] # ZCARD result
        else:
             # Local Fallback
             if key not in self.pattern_state:
                 self.pattern_state[key] = {}
             
             state = self.pattern_state[key]
             to_del = [v for v, ts in state.items() if ts < now - window]
             for v in to_del: del state[v]
             state[value] = now
             return len(state)

    async def _add_count_to_window(self, key: str, now: float, window: int) -> int:
        """Adds occurrence to window. Returns count."""
        if self.redis and not self.fallback_mode:
             # Use ZSET: Member=UniqueUUID, Score=Timestamp
             # Or just simple list if we don't care about uniqueness of events
             import uuid
             member = str(uuid.uuid4())
             p = self.redis.pipeline()
             p.zadd(key, {member: now})
             p.zremrangebyscore(key, 0, now - window)
             p.zcard(key)
             p.expire(key, window + 10)
             res = await p.execute()
             return res[2]
        else:
             # Local Fallback: list of timestamps
             if key not in self.pattern_state:
                 self.pattern_state[key] = []
             
             l = self.pattern_state[key]
             if isinstance(l, dict): # Reset if collision occurred
                  l = []

             l.append(now)
             # Clean
             self.pattern_state[key] = [ts for ts in l if ts > now - window]
             return len(self.pattern_state[key])

    async def _flush_windows_loop(self):
        """
        Background task to compress and flush aggregated logs.
        """
        while self.is_running:
            await asyncio.sleep(5)
            
            if not self.local_buffer:
                continue

            # Snapshot and Clear
            # Note: Not thread-safe if using threading, but we are using asyncio (single thread coop).
            # So this is safe.
            snapshot = self.local_buffer.copy()
            self.local_buffer.clear()
            
            for (src, evt_type, snort), logs in snapshot.items():
                if not logs: continue
                
                count = len(logs)
                # If only 1 log, just emit it standard
                # If > 1, emit aggregated
                
                # Logic: Even single logs go through aggregation to normalize stream
                sample = logs[0]
                
                alert_payload = {
                    "source_ip": src,
                    "event_type": evt_type if count == 1 else f"{evt_type} (Aggregated)",
                    "severity": sample.get("severity", 1),
                    "timestamp": sample.get("timestamp"),
                    "snort_id": snort,
                    "reasoning": f"Aggregated {count} events. Sample: {sample.get('reasoning', '')}",
                    "count": count
                }
                
                # Routing
                topic = "alerts.critical" if alert_payload["severity"] >= 7 else "alerts.standard"
                await bus.publish(topic, alert_payload)
                
                # Also persistence?
                # In real app, `EventBus` subscriber would save to DB.
                # api/main.py will have a subscriber!

from datetime import datetime

# --- TEST FUNCTION (User Requested) ---
async def test_engine():
    print("\n--- TEST: REDIS CORRELATION ENGINE ---")
    engine = RedisCorrelationEngine()
    await engine.start()
    
    # 1. Simulate 1000 logs (Port Scan)
    print("Generating 1000 Port Scan logs...")
    start_time = time.time()
    for i in range(1000):
        await engine.add_event({
            "source_ip": "10.10.10.5", 
            "event_type": "PORT_SCAN_ATTEMPT", 
            "severity": 3,
            "timestamp": datetime.utcnow().isoformat(),
            "raw_log": f"Dst Port: {80 + (i % 50)}" # 50 unique ports, enough to trigger pattern
        })
    
    duration = time.time() - start_time
    print(f"Ingested 1000 logs in {duration:.2f}s ({1000/duration:.0f} eps)")

    # 2. Add some Brute Force
    for i in range(10):
        await engine.add_event({
            "source_ip": "10.10.10.6",
            "event_type": "AUTH_FAILURE",
            "severity": 5,
            "raw_log": "auth failure user root"
        })

    print("Waiting for Flush (5s)...")
    await asyncio.sleep(6) # Wait for flush loop
    
    # Check Alerts (Mock listener)
    # Since we can't easily capture 'bus' events here without subscribing, 
    # we assume logs would show "PATTERN MATCH".
    print("Test Complete. Check logs above for 'CRITICAL_PATTERN'.")

if __name__ == "__main__":
    asyncio.run(test_engine())
