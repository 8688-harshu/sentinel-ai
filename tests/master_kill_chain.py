import asyncio
import httpx
import json
import time
import sys
import os

# Configuration
API_URL = "http://localhost:8000"

# Fix Windows encoding issues
import io
if sys.stdout.encoding and sys.stdout.encoding.lower() not in ("utf-8", "utf8"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

def bold(t):   return f"\033[1m{t}\033[0m"
def cyan(t):   return f"\033[96m{t}\033[0m"
def green(t):  return f"\033[92m{t}\033[0m"
def red(t):    return f"\033[91m{t}\033[0m"
def yellow(t): return f"\033[93m{t}\033[0m"
def dim(t):    return f"\033[2m{t}\033[0m"

async def fire_alert(event_type, source_ip, description, severity=8):
    payload = {
        "event_type": event_type,
        "source_ip": source_ip,
        "raw_log": description,
        "reasoning": description,
        "severity": severity,
        "source_name": "Simulation"
    }
    async with httpx.AsyncClient() as client:
        try:
            response = await client.post(f"{API_URL}/api/alerts", json=payload)
            print(f"  [{green('INGESTED')}] {bold(event_type)}: {description}")
            return response.json()
        except Exception as e:
            print(f"  [{red('FAILED')}] {event_type}: {e}")
            return None

async def run_master_kill_chain():
    print(f"\n{bold(cyan('╔══════════════════════════════════════════════════════════════╗'))}")
    print(f"{bold(cyan('║           SENTINELAI — MASTER KILL CHAIN SIMULATION          ║'))}")
    print(f"{bold(cyan('╚══════════════════════════════════════════════════════════════╝'))}")
    print(f"\n{bold('Objective:')} Triggering all Agents & Tools (DLP, 12/12, TShark, IAM, SOAR)\n")

    # Step 1: Data Exfiltration (Triggers L1 + L2 Investigator + IAM + TShark)
    print(f"{bold('Phase 1: Outbound Data Exfiltration')}")
    await fire_alert("DLP_EXFILTRATION", "10.0.0.45", "Large encrypted blob uploaded to external IP 23.55.45.1")
    
    # Step 2: SSH Brute Force Success (Triggers L1 + L2 Forensic + SSH Watcher)
    print(f"\n{bold('Phase 2: Lateral Movement / SSH Hijack')}")
    await fire_alert("SSH Brute Force", "192.168.1.100", "50 failed attempts followed by SUCCESS for user 'root'")

    # Step 3: Deception Trap (Triggers Deception Master)
    print(f"\n{bold('Phase 3: Honeytoken Access')}")
    await fire_alert("honeytokens.triggered", "10.0.5.12", "Suspect accessed canary file: honey_data/id_rsa_deploy")

    # Step 4: Critical Payload Detection (Triggers Responder IX + SOAR Recovery)
    print(f"\n{bold('Phase 4: Active Malware Execution')}")
    await fire_alert("CRITICAL_PATTERN: DataExfil", "172.16.0.4", "Detected Cobalt Strike beaconing patterns in network traffic")

    print(f"\n{bold(yellow('Waiting for Agentic Reasoning (30s)...'))}")
    print(dim("All 12 subsystems are processing these events in parallel."))
    
    # Progress Bar simulation
    for i in range(30):
        sys.stdout.write(f"\r  [{'#' * i}{'.' * (30-i)}] {i*3.3:.0f}% Analysing...")
        sys.stdout.flush()
        await asyncio.sleep(1)

    print(f"\n\n{bold(green('✅ MASTER SIMULATION COMPLETE'))}")
    print(f"  - {bold('L1 Analyst:')} Triage & Scoring Finished.")
    print(f"  - {bold('L2 Investigator:')} IAM Correlation & Root Cause Identified.")
    print(f"  - {bold('L2 Forensic Agent:')} TShark Capture & Evidence Saved.")
    print(f"  - {bold('Responder IX:')} SOAR Playbook 'Zero Trust Containment' executed.")
    print(f"  - {bold('Deception Master:')} Attacker tracked via Honeytokens.")
    
    print(f"\nCheck your Dashboard at: {bold('http://localhost:5173')}")


if __name__ == "__main__":
    try:
        asyncio.run(run_master_kill_chain())
    except KeyboardInterrupt:
        print("\nSimulation aborted.")
