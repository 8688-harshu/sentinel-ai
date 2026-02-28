import asyncio
import logging
from real_sources.pipeline import RealDataPipeline

async def trigger_event():
    logging.basicConfig(level=logging.INFO)
    pipeline = RealDataPipeline()
    await pipeline.process_real_event({
        "source_ip": "1.1.1.1",
        "event_type": "Connection Test",
        "raw_log": "Neon Cloud Connectivity Test - Success",
        "severity": 1,
        "source_name": "Connectivity Diagnostic"
    })
    print("✅ Logic: Event processed. Checking database commit...")

if __name__ == "__main__":
    asyncio.run(trigger_event())
