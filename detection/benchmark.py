import asyncio
import time
import uuid
import statistics
from detection.sigma_engine import SigmaEngine

async def run_benchmark():
    engine = SigmaEngine()
    print("[*] Loading Rules...")
    start = time.time()
    await engine.load_rules()  # Loads from detection/rules (20 rules)
    load_time = time.time() - start
    print(f"[+] Loaded {len(engine.rules)} rules in {load_time:.4f}s")

    # Generate Synthetic Events
    # Mix of benign and malicious
    events = []
    
    # 1. Mimikatz (Should Match)
    events.append({
        "CommandLine": "C:\\Temp\\mimikatz.exe privilege::debug",
        "Image": "C:\\Temp\\mimikatz.exe",
        "ParentImage": "cmd.exe"
    })
    
    # 2. Benign Windows Event
    events.append({
        "CommandLine": "svchost.exe -k netsvcs",
        "Image": "C:\\Windows\\System32\\svchost.exe"
    })
    
    # 3. Port Scan (Zeek)
    events.append({
        "conn_state": "S0",
        "history": "S",
        "service": "conn"
    })
    
    # 4. PsExec
    events.append({
        "Image": "psexec.exe",
        "CommandLine": "psexec.exe -s \\\\10.0.0.5 cmd.exe"
    })
    
    # Fill up to 10,000 events
    total_events = 10000
    dataset = (events * (total_events // len(events)) + events)[:total_events]
    
    print(f"[*] Benchmarking with {total_events} events...")
    
    match_counts = 0
    start_bench = time.time()
    
    for evt in dataset:
        matches = await engine.match(evt)
        if matches:
            match_counts += 1
            
    end_bench = time.time()
    duration = end_bench - start_bench
    throughput = total_events / duration
    
    print(f"\n--- BENCHMARK RESULTS ---")
    print(f"Total Time: {duration:.4f}s")
    print(f"Throughput: {throughput:.2f} events/second")
    print(f"Matches Found: {match_counts}")
    print(f"Latency per Event: {(duration * 1000 / total_events):.4f} ms")

if __name__ == "__main__":
    asyncio.run(run_benchmark())
