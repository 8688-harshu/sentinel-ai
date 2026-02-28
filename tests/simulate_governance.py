import asyncio
import httpx
import json
import uuid
from datetime import datetime, timezone

API_URL = "http://localhost:8000/api/alerts"

async def simulate_internal_phishing():
    print("🚀 Starting Governance & Compliance Simulation...")
    trace_id = f"GOV-{uuid.uuid4().hex[:6].upper()}"
    
    # Simulation: Attacker reused a session token from an unknown ASN
    # We set ueba_score to 0.99 to ensure the agent notices the anomaly.
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": "185.220.101.44", # Known Tor node IP
        "event_type": "ANOMALOUS_TOKEN_REUSE",
        "severity": 9,
        "raw_log": f"Session Hijack Detected: Token ABC-123 reused from unexpected ASN (Old: 13335, New: 40676). Trace: {trace_id}",
        "reasoning": "UEBA Engine detected mid-session geolocation shift from India to Canada.",
        "ueba_score": 0.99,
        "trace_id": trace_id,
        "source_name": "ZeroTrustMonitor"
    }

    async with httpx.AsyncClient() as client:
        print(f"Phase 1: Ingesting Phishing Alert (Trace: {trace_id})...")
        resp = await client.post(API_URL, json=event)
        if resp.status_code == 202:
            print("✅ Alert Ingested.")
        else:
            print(f"❌ Failed: {resp.status_code}")
            return

    print("Phase 2: Waiting for Agentic Reasoning (Task 4: Session Guard)...")
    print("Agent should detect the token theft and attempt a Revoke_Token or Block.")
    print("Due to Task 1 guardrails, it should result in 'AWAITING_APPROVAL' if confidence < 85%.")
    
    # Wait for processing
    await asyncio.sleep(15)

    print("-" * 40)
    print("Verification Checklist:")
    print("  [ ] Governance Audit Log: Check data/governance_audit.log for signed packets.")
    print("  [ ] Dashboard: Check for 'AWAITING_APPROVAL' status.")
    print("  [ ] XAI: Reasoning should include MITRE T1550.004 or T1539.")
    print("-" * 40)
    print("Simulation execution finished. Check the SentinelAI Dashboard context.")

if __name__ == "__main__":
    asyncio.run(simulate_internal_phishing())
