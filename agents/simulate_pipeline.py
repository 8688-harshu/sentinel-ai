import asyncio
import logging
from agents import orchestrator

# Configure Logging
logger = logging.getLogger("Simulation")
logging.basicConfig(level=logging.INFO)

async def run_simulation():
    print("\n--- SENTINEL AI: AGENT PIPELINE SIMULATION ---\n")
    
    # 1. Simulate High Severity Alert (SSH Brute Force)
    alert = {
        "event_type": "SSH Brute Force",
        "source_ip": "10.10.10.6",
        "severity": 9,
        "raw_log": "Failed password for root from ... repeated 50 times"
    }
    
    print(f"[Trigger] Incoming High-Severity Alert: {alert['event_type']} from {alert['source_ip']}")
    reports = await orchestrator.process_event(alert)
    
    # Print Results
    for rep in reports:
        if isinstance(rep, Exception):
            print(f"Error: {rep}")
            continue
            
        print(f"\n--- REPORT: {rep.agent_id} ({rep.status}) ---")
        for thought in rep.thoughts:
            print(f"> Tool: {thought.tool_name} | Reasoning: {thought.reasoning}")
        for action in rep.actions:
            print(f">> Output: {action.output}")
        print(f"Final Verdict: {rep.final_verdict}\n")

if __name__ == "__main__":
    try:
        asyncio.run(run_simulation())
    except Exception as e:
        print(f"Simulation Failed: {e}")
