import logging
import asyncio
from datetime import datetime
from intel.tip import ThreatIntelPlatform

logger = logging.getLogger("FeedScheduler")

class FeedScheduler:
    """
    Background Task to keep Threat Feeds updated locally.
    """
    def __init__(self, db_path="threat_intel.db"):
        self.tip = ThreatIntelPlatform(db_path)
        self.last_run = {}
        self.running = False
        
    async def stop(self):
        """Stops the scheduler loop and closes the tip session."""
        self.running = False
        await self.tip.close()

    async def start(self):
        """Starts the scheduler loop."""
        self.running = True
        logger.info("Starting Threat Intel Feed Scheduler...")
        
        # Initial Run
        await self.update_feeds()
        
        while self.running:
            try:
                # Use a smaller sleep interval to check self.running more frequently
                for _ in range(180): # 180 * 10s = 30 mins
                    if not self.running: break
                    await asyncio.sleep(10)
                
                if self.running:
                    await self.update_feeds()
            except asyncio.CancelledError:
                break


    async def update_feeds(self):
        """Checks if feeds need update based on schedule."""
        now = datetime.utcnow()
        
        # 1. Feodo Tracker (Every 1h)
        if self._should_run("feodo", hours=1):
            try:
                c = await self.tip.fetch_feodo_tracker()
                self._log_run("feodo", c)
            except Exception as e:
                logger.error(f"Feodo failed: {e}")
            
        # 2. URLhaus (Every 30m)
        if self._should_run("urlhaus", minutes=30):
            try:
                c = await self.tip.fetch_urlhaus()
                self._log_run("urlhaus", c)
            except Exception as e:
                logger.error(f"URLhaus failed: {e}")
            
        # 3. MalwareBazaar (Every 2h)
        if self._should_run("mb", hours=2):
            try:
                c = await self.tip.fetch_malware_bazaar()
                self._log_run("mb", c)
            except Exception as e:
                logger.error(f"MalwareBazaar failed: {e}")
            
        # 4. OTX (Every 6h)
        if self._should_run("otx", hours=6):
            try:
                c = await self.tip.fetch_otx()
                self._log_run("otx", c)
            except Exception as e:
                logger.error(f"OTX failed: {e}")

    def _should_run(self, name: str, hours=0, minutes=0) -> bool:
        last = self.last_run.get(name)
        if not last: return True
        
        delta = datetime.utcnow() - last
        threshold = (hours * 3600) + (minutes * 60)
        return delta.total_seconds() > threshold

    def _log_run(self, name: str, count: int):
        self.last_run[name] = datetime.utcnow()
        if count > 0:
            logger.info(f"Feed '{name}' updated: {count} new/updated IOCs.")
