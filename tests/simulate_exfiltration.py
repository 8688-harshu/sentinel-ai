import asyncio
import httpx
import json
import time
from datetime import datetime, timezone

API_URL = "http://localhost:8000/api/alerts"

async def simulate_dlp_event():
    print("🚀 Starting Data Exfiltration Simulation...")
    start_time = time.time()

    # 1. Ingest DLP Alert
    dlp_alert = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": "10.0.0.45",
        "event_type": "DLP_EXFILTRATION",
        "snort_id": "DLP_HIGH_PRIORITY",
        "severity": 10,
        "raw_log": "Sensitive Data Exfiltration: finance_records.xlsx | Destination: 185.123.44.11",
        "reasoning": "DLP sensor triggered on high-value file transfer.",
        "source_name": "SentinelDLP"
    }

    async with httpx.AsyncClient() as client:
        print("Step 1: Ingesting DLP Alert...")
        resp = await client.post(API_URL, json=dlp_alert)
        if resp.status_code != 202:
            print(f"❌ Failed to ingest: {resp.status_code}")
            return

    # 2. Wait for correlation and agent processing
    print("Step 2: Waiting for correlation and agent response (L2 Investigator)...")
    # In a real environment, we'd listen to the WebSocket.
    # Here we wait briefly and check the alert status or logs.
    await asyncio.sleep(30.0) 

    end_time = time.time()
    elapsed = end_time - start_time
    
    print("-" * 40)
    print(f"✅ Simulation Complete in {elapsed:.2f}s")
    if elapsed < 2.0:
        print("🏆 SUCCESS CRITERIA MET: Response under 2 seconds!")
    else:
         print("⚠️ WARNING: Response time exceeded 2 seconds.")
    print("-" * 40)
    print("Verification checklist:")
    print("  [ ] DLP detect alert (API Ingested)")
    print("  [ ] IAM correlation (Agent Context)")
    print("  [ ] TShark capture (Forensic Imaging / Capture tool)")
    print("  [ ] Dashboard report (Check WebSocket/Browser)")

if __name__ == "__main__":
    asyncio.run(simulate_dlp_event())
