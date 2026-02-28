import asyncio
import logging
import sqlite3
import json
import os
import time
from datetime import datetime
from typing import List

# Import our L1 Agent
from agents.triage_agent_l1 import TriageAgentL1
from api.websocket_manager import ws_manager
from core.event_bus import bus

logger = logging.getLogger("RealPipeline")

# How long (seconds) to suppress identical duplicate events
_DEDUP_TTL = 60

class RealDataPipeline:
    def __init__(self):
        self.triage_agent = TriageAgentL1()
        self.running = False
        try:
            self.loop = asyncio.get_event_loop()
        except RuntimeError:
            self.loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self.loop)
        self._virtual_blocklist = self._load_blocks()
        # Dedup cache: key -> last_seen_timestamp
        self._dedup_cache: dict = {}

    def _load_blocks(self):
        """Load persistent blocks from DB."""
        try:
            conn = sqlite3.connect('sentinel.db')
            curr = conn.cursor()
            curr.execute("SELECT ip FROM virtual_firewall")
            ips = {row[0] for row in curr.fetchall()}
            conn.close()
            return ips
        except: return set()

    def add_to_blocklist(self, ip: str):
        """Manually or automatically blacklist an IP internally and persistently."""
        if ip in self._virtual_blocklist: return
        self._virtual_blocklist.add(ip)
        try:
            conn = sqlite3.connect('sentinel.db')
            conn.execute("INSERT OR IGNORE INTO virtual_firewall (ip) VALUES (?)", (ip,))
            conn.commit()
            conn.close()
        except: pass
        logger.warning(f"🛡️ [PERSISTENT BLOCK] IP {ip} blackholed and saved to DB.")

    async def start_all_sources(self):
        """Start all real data sources — ZERO-LATENCY PARALLEL MODE (Task 1)."""
        # Listen for block events from the EventBus to sync virtual firewall
        async def _sync_blocks(event):
            verdict = str(event.get("final_verdict", "")).upper()
            if "BLOCK" in verdict or "VIRTUAL" in verdict:
                ip = event.get("trigger_event", {}).get("source_ip")
                if ip: self.add_to_blocklist(ip)
        
        await bus.subscribe("agent_reports", _sync_blocks)

        self.running = True
        logger.info("🚀 Starting REAL data pipeline — ZERO-LATENCY PARALLEL MODE (asyncio.gather)...")

        # Import sources here to avoid circular imports
        from real_sources.ssh_watcher import monitor_ssh_logs
        from real_sources.file_watcher import monitor_files
        from real_sources.network_watcher import monitor_network
        from real_sources.process_watcher import monitor_processes
        from real_sources.email_watcher import monitor_emails
        from real_sources.honeyport_watcher import start_honeyport
        
        # --- AGENTLESS REMOTE SOURCES ---
        from sensors.ssh_remote_puller import RemoteSSHPuller
        from real_sources.remote_email_watcher import RemoteEmailWatcher

        friend_ip       = os.getenv("FRIEND_IP")
        friend_hostname = os.getenv("FRIEND_HOSTNAME", "")  # e.g. "friends-pc.local" or DuckDNS hostname
        friend_user     = os.getenv("FRIEND_SSH_USER")
        friend_pass     = os.getenv("FRIEND_SSH_PASS")

        # ── Auto-discover IP from hostname (survives WiFi changes) ──────────────
        if friend_hostname:
            try:
                import socket as _socket
                resolved = _socket.gethostbyname(friend_hostname)
                if resolved and resolved != friend_ip:
                    logger.info(f"🔍 Hostname '{friend_hostname}' resolved to {resolved} (was {friend_ip}) — updating")
                    friend_ip = resolved
                    # Persist resolved IP back to .env so it shows in dashboard
                    os.environ["FRIEND_IP"] = friend_ip
            except Exception as e:
                logger.warning(f"Hostname resolution failed for '{friend_hostname}': {e} — using FRIEND_IP={friend_ip}")

        self.ssh_puller   = RemoteSSHPuller(friend_ip, friend_user, friend_pass, self)
        self.remote_email = RemoteEmailWatcher(self)

        # ── Task 1: Side-by-side terminal log banner ───────────────────────────
        _sep = "═" * 66
        print(f"\n{_sep}")
        print(f"  [My_PC    ] 🟢 SSH/Network/Process/File/Email — STREAMING LIVE")
        print(f"  [Friend_PC] 🟡 RemoteSSHPuller ({friend_ip or 'unconfigured'}) — PERSISTENT TAIL")
        print(f"  Mode: asyncio.gather() — ALL SOURCES PARALLEL, ZERO SEQUENTIAL DELAY")
        print(f"{_sep}\n")

        async def _remote_monitor_loop():
            nonlocal friend_ip
            while self.running:
                # Re-resolve hostname every loop in case IP changed
                if friend_hostname:
                    try:
                        import socket as _socket
                        resolved = _socket.gethostbyname(friend_hostname)
                        if resolved and resolved != friend_ip:
                            logger.info(f"🔄 IP changed: {friend_ip} → {resolved}. Reconnecting...")
                            friend_ip = resolved
                            os.environ["FRIEND_IP"] = friend_ip
                            self.ssh_puller.host = friend_ip
                            self.ssh_puller.running = False  # force reconnect
                    except Exception:
                        pass

                if not self.ssh_puller.client or not self.ssh_puller.running:
                    logger.info(f"🔄 [Friend_PC] Establishing PERSISTENT streaming connection → {friend_ip}...")
                    if await asyncio.to_thread(self.ssh_puller.connect):
                        logger.info(f"✅ [Friend_PC] PERSISTENT stream active on {friend_ip} | pipe OPEN")
                        # Task 1: start_monitoring keeps all SSH channels open between checks
                        self.ssh_puller.start_monitoring()
                    else:
                        logger.debug(f"[Friend_PC] {friend_ip} unreachable. Will retry in 60s.")
                await asyncio.sleep(60)

        # Start background persistent-connection heartbeat
        asyncio.create_task(_remote_monitor_loop())
        
        await asyncio.gather(
            monitor_ssh_logs(self),
            monitor_files(self),
            monitor_network(self),
            monitor_processes(self),
            monitor_emails(self),
            start_honeyport(self),
            self.remote_email.start()
        )

    async def process_real_event(self, event: dict):
        """Handle a detected real event."""
        source_ip  = event.get("source_ip", "Unknown")
        event_type = event.get("event_type", "")

        # --- VIRTUAL FIREWALL CHECK ---
        if source_ip in self._virtual_blocklist:
            logger.warning(f"🚫 [VIRTUAL FIREWALL] Dropped traffic from blacklisted IP: {source_ip}")
            return

        # --- GLOBAL DEDUP GATE ---
        # Key = semantic identity (type + source + node). raw_log intentionally excluded
        # because it contains PIDs/timestamps that change every call but mean the same event.
        dedup_key = f"{event_type}|{source_ip}|{event.get('system_id', '')}"
        now = time.monotonic()
        if dedup_key in self._dedup_cache:
            if now - self._dedup_cache[dedup_key] < _DEDUP_TTL:
                return  # silent drop — duplicate within TTL window
        self._dedup_cache[dedup_key] = now
        # Trim cache to avoid unbounded growth
        if len(self._dedup_cache) > 2000:
            oldest = sorted(self._dedup_cache, key=lambda k: self._dedup_cache[k])[:500]
            for k in oldest:
                del self._dedup_cache[k]

        event["is_real"]   = 1
        event["demo"]      = 0
        event["timestamp"] = event.get("timestamp", datetime.utcnow().isoformat())
        event["system_id"] = event.get("system_id", "My_PC")

        logger.info(f"🔍 Analyzing REAL event: {event_type} from {source_ip} ({event['system_id']})")

        # Run through Triage L1
        result = await self.triage_agent.analyze(event)
        
        if not result:
            return # Event was suppressed/dropped
            
        # Prepare for broadcast/storage
        alert_data = {
            "timestamp": result.timestamp,
            "source_ip": result.source_ip,
            "event_type": result.event_type,
            "severity": result.final_severity,
            "status": "Escalated" if result.final_severity >= 8 else "NEW",
            "reasoning": result.reasoning,
            "is_real": 1,
            "demo": 0,
            "source_name": event.get("source_name", "Unknown"),
            "system_id": event["system_id"]
        }

        # Publish to EventBus so persist_alert_handler (in main.py) picks it up
        await bus.publish("alerts.critical" if result.final_severity >= 8 else "alerts.standard", alert_data)
        
        # Task 4: The Enforcer - Autonomous Remediation
        if result.final_severity >= 8 and (event["system_id"] == "Friend_PC" or event["system_id"] == "Friend_PC") and source_ip != "0.0.0.0":
             if hasattr(self, 'ssh_puller') and self.ssh_puller:
                 logger.warning(f"🛡️ [ENFORCER] Critical threat detected on Friend_PC. Attempting remote block for {source_ip}")
                 await asyncio.to_thread(self.ssh_puller.block_ip, source_ip)
                 
                 # Locally block too
                 self._virtual_blocklist.add(source_ip)

        logger.info(f"✅ Real event processed. Severity: {result.final_severity}")

pipeline = RealDataPipeline()
