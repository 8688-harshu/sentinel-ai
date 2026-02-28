"""
SentinelAI Performance Benchmark
=================================
Measures throughput, latency percentiles, and subsystem performance.

Usage:
    python tests/performance_test.py
    python tests/performance_test.py --target-rps 2000 --duration 30

Targets
-------
    Throughput  : >1,000 logs/sec
    Latency p95 : <500ms
    Agent resp  : <5s
    Sigma match : >10,000 events/sec
"""

import argparse
import asyncio
import json
import logging
import os
import random
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from statistics import mean, median, stdev
from typing import Dict, List, Tuple

import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

_CFG = {"api_url": os.getenv("API_URL", "http://localhost:8000")}
API_URL = _CFG["api_url"]   # shortcut (read at call time via _CFG)
logging.basicConfig(level=logging.WARNING)

# ── ANSI ──────────────────────────────────────────────────────────────────────
G, Y, R, C, B, RS = ("\033[92m", "\033[93m", "\033[91m",
                      "\033[96m", "\033[1m",  "\033[0m")
def green(t):  return f"{G}{t}{RS}"
def yellow(t): return f"{Y}{t}{RS}"
def red(t):    return f"{R}{t}{RS}"
def cyan(t):   return f"{C}{t}{RS}"
def bold(t):   return f"{B}{t}{RS}"
def pass_fail(val, target, unit="", lo=True):
    """lo=True means lower is better (latency). lo=False means higher is better (throughput)."""
    ok   = (val <= target) if lo else (val >= target)
    disp = f"{val:.1f}{unit}"
    return (green(disp) + "  PASS") if ok else (red(disp) + f"  FAIL (target: {target}{unit})")


# ── Sample events ─────────────────────────────────────────────────────────────
_TYPES = [
    "Port Scan", "SSH Brute Force", "SQL Injection",
    "HONEYPOT_TRIGGERED: token1", "Data Exfiltration Attempt",
    "Malicious PowerShell Execution", "C2 Communication",
    "After-Hours Login", "Lateral Movement - PsExec", "Mass File Encryption",
]
_SNORT_IDS = ["2000001", "2001219", "2001973", "1000001", None]

def _random_event() -> dict:
    return {
        "source_ip":  f"192.168.{random.randint(1,254)}.{random.randint(1,254)}",
        "event_type": random.choice(_TYPES),
        "severity":   random.randint(1, 10),
        "snort_id":   random.choice(_SNORT_IDS),
        "raw_log":    f"sim-{random.randint(0, 99999):05d}",
        "timestamp":  datetime.now(timezone.utc).isoformat(),
    }


# ─────────────────────────────────────────────────────────────────────────────
#   1. THROUGHPUT BENCHMARK
# ─────────────────────────────────────────────────────────────────────────────
async def bench_throughput(duration_s: float = 15.0,
                            concurrency: int = 50) -> dict:
    """
    Drives concurrent requests for `duration_s` seconds.
    Returns achieved RPS.
    """
    print(f"\n{bold('Benchmark 1: Throughput')}")
    print(f"  Duration={duration_s}s  Concurrency={concurrency}")

    latencies: List[float] = []
    errors: int  = 0
    stop_time    = time.monotonic() + duration_s

    async def worker(client: httpx.AsyncClient):
        nonlocal errors
        while time.monotonic() < stop_time:
            e = _random_event()
            t0 = time.monotonic()
            try:
                r = await client.post("/api/alerts", json=e, timeout=5.0)
                lat = (time.monotonic() - t0) * 1000
                if r.status_code < 300:
                    latencies.append(lat)
                else:
                    errors += 1
            except Exception:
                errors += 1

    async with httpx.AsyncClient(base_url=API_URL,
                                  limits=httpx.Limits(max_connections=concurrency + 10,
                                                      max_keepalive_connections=concurrency)) as client:
        tasks = [asyncio.create_task(worker(client)) for _ in range(concurrency)]
        await asyncio.gather(*tasks)

    total = len(latencies) + errors
    rps   = round(total / duration_s, 1)
    lat_sorted = sorted(latencies)
    p0   = lat_sorted[0]   if lat_sorted else 0
    p50  = lat_sorted[int(len(lat_sorted) * 0.50)] if lat_sorted else 0
    p95  = lat_sorted[int(len(lat_sorted) * 0.95)] if lat_sorted else 0
    p99  = lat_sorted[int(len(lat_sorted) * 0.99)] if lat_sorted else 0
    pmax = lat_sorted[-1]  if lat_sorted else 0

    print(f"  Total requests : {total}  ({errors} errors)")
    print(f"  Throughput     : {pass_fail(rps, 1000, ' rps', lo=False)}")
    print(f"  Latency p50    : {pass_fail(p50, 200, 'ms')}")
    print(f"  Latency p95    : {pass_fail(p95, 500, 'ms')}")
    print(f"  Latency p99    : {pass_fail(p99, 1000, 'ms')}")
    print(f"  Latency max    : {pmax:.1f}ms")

    return {
        "rps": rps, "errors": errors,
        "p50_ms": p50, "p95_ms": p95, "p99_ms": p99, "max_ms": pmax,
    }


# ─────────────────────────────────────────────────────────────────────────────
#   2. SIGMA RULE MATCHING SPEED
# ─────────────────────────────────────────────────────────────────────────────
async def bench_sigma(n_events: int = 50_000) -> dict:
    """
    Loads the SigmaEngine locally and benchmarks matcher throughput.
    """
    print(f"\n{bold('Benchmark 2: Sigma Rule Matching Speed')}")

    try:
        from detection.sigma_engine import SigmaEngine
        engine = SigmaEngine()
        await engine.load_rules()
        rule_count = len(engine.rules)
        print(f"  Rules loaded: {rule_count}")
    except Exception as e:
        print(f"  {red('SKIP')} SigmaEngine unavailable: {e}")
        return {"error": str(e)}

    if rule_count == 0:
        print(f"  {yellow('SKIP')} No rules loaded — add YAML rules to detection/rules/")
        return {"rule_count": 0}

    # Generate test events
    test_events = [_random_event() for _ in range(n_events)]
    # Mix in some that should match
    for e in test_events[::10]:
        e["event_type"] = "SSH Brute Force"

    t0  = time.monotonic()
    hits = 0
    for ev in test_events:
        matches = await engine.match(ev)
        hits   += len(matches)
    elapsed    = time.monotonic() - t0
    events_sec = round(n_events / elapsed)

    print(f"  Events tested  : {n_events}")
    print(f"  Match hits     : {hits}")
    print(f"  Throughput     : {pass_fail(events_sec, 10_000, ' ev/s', lo=False)}")
    print(f"  Time elapsed   : {elapsed:.2f}s")

    return {"events_sec": events_sec, "hits": hits, "rule_count": rule_count}


# ─────────────────────────────────────────────────────────────────────────────
#   3. LLM INFERENCE TIME
# ─────────────────────────────────────────────────────────────────────────────
async def bench_llm(n_queries: int = 3) -> dict:
    """
    Sends n_queries through the NL analyst SSE endpoint and measures
    time-to-first-token and full-response time.
    """
    print(f"\n{bold('Benchmark 3: LLM Inference Time')}")

    questions = [
        "What is the current threat level?",
        "Which source IP sent the most alerts today?",
        "Explain the SSH brute force pattern.",
    ]

    times_to_first   : List[float] = []
    times_to_complete: List[float] = []

    async with httpx.AsyncClient(base_url=API_URL, timeout=120.0) as client:
        for i, q in enumerate(questions[:n_queries]):
            t0 = time.monotonic()
            tf = None
            try:
                async with client.stream("POST", "/api/analyst/query",
                                         json={"question": q, "context_window": 20}) as resp:
                    async for line in resp.aiter_lines():
                        if line.startswith("event: token") and tf is None:
                            tf = time.monotonic() - t0
                            times_to_first.append(tf * 1000)
                        if line.startswith("event: complete"):
                            times_to_complete.append((time.monotonic() - t0) * 1000)
                            break
            except Exception as e:
                print(f"  Query {i+1}: {red(str(e)[:60])}")
            else:
                ttf_ms = tf * 1000 if tf else 0
                print(f"  Query {i+1}: first-token={ttf_ms:.0f}ms  full={times_to_complete[-1]:.0f}ms")

    if times_to_complete:
        avg_complete = mean(times_to_complete)
        avg_first    = mean(times_to_first) if times_to_first else 0
        print(f"\n  Avg time-to-first-token : {avg_first:.0f}ms")
        print(f"  Avg full response       : {pass_fail(avg_complete / 1000, 5, 's')}")
        return {"avg_first_ms": avg_first, "avg_complete_ms": avg_complete}
    else:
        print(f"  {yellow('SKIP')} LLM endpoint not responding (Ollama offline?)")
        return {}


# ─────────────────────────────────────────────────────────────────────────────
#   4. AGENT RESPONSE TIME
# ─────────────────────────────────────────────────────────────────────────────
async def bench_agent_response() -> dict:
    """
    Dispatches a critical event and measures time until the agent reports back.
    """
    print(f"\n{bold('Benchmark 4: Agent Response Time')}")

    event = {
        "source_ip":  "10.99.99.1",
        "event_type": "CRITICAL_INTRUSION",
        "severity":   10,
        "snort_id":   "1000001",
        "raw_log":    "Benchmark agent dispatch",
        "timestamp":  datetime.now(timezone.utc).isoformat(),
    }

    t0 = time.monotonic()
    try:
        async with httpx.AsyncClient(base_url=API_URL, timeout=30.0) as c:
            r = await c.post("/api/agents/dispatch", json=event)
            elapsed = (time.monotonic() - t0) * 1000
            if r.status_code == 200:
                data = r.json()
                print(f"  Dispatched to {data.get('reports',0)} agent(s)  "
                      f"in {pass_fail(elapsed, 5000, 'ms')}")
                return {"dispatch_ms": elapsed, "reports": data.get("reports", 0)}
            else:
                print(f"  {yellow('SKIP')} /api/agents/dispatch returned {r.status_code}")
                return {}
    except Exception as e:
        print(f"  {yellow('SKIP')} agents unavailable: {e}")
        return {}


# ─────────────────────────────────────────────────────────────────────────────
#   5. WEBSOCKET DELIVERY LATENCY
# ─────────────────────────────────────────────────────────────────────────────
async def bench_websocket(n_messages: int = 20) -> dict:
    """
    Connects to WS, injects n alerts, measures delivery latency.
    """
    print(f"\n{bold('Benchmark 5: WebSocket Delivery Latency')}")

    try:
        import websockets
    except ImportError:
        print(f"  {yellow('SKIP')} websockets package not installed")
        return {}

    ws_url  = API_URL.replace("http://", "ws://").replace("https://", "wss://") + "/ws"
    received: List[float] = []
    send_times: Dict[str, float] = {}

    async def listen(ws):
        try:
            async for raw in ws:
                t_recv = time.monotonic()
                try:
                    msg = json.loads(raw)
                    cid = msg.get("correlation_id")
                    if cid in send_times:
                        received.append((t_recv - send_times.pop(cid)) * 1000)
                except Exception:
                    pass
        except Exception:
            pass

    try:
        async with websockets.connect(ws_url, open_timeout=5) as ws:
            listener = asyncio.create_task(listen(ws))

            async with httpx.AsyncClient(base_url=API_URL, timeout=10.0) as hc:
                for i in range(n_messages):
                    cid = f"bench-{i:04d}"
                    ev  = _random_event()
                    ev["snort_id"] = "1000001"   # critical → goes via bus → WS broadcast
                    send_times[cid] = time.monotonic()
                    await hc.post("/api/alerts", json=ev)
                    await asyncio.sleep(0.1)

            await asyncio.sleep(2.0)   # drain
            listener.cancel()

    except Exception as e:
        print(f"  {yellow('SKIP')} WS unavailable: {e}")
        return {}

    if received:
        avg  = mean(received)
        p95  = sorted(received)[int(len(received) * 0.95)]
        print(f"  Messages received: {len(received)}/{n_messages}")
        print(f"  Latency avg      : {avg:.1f}ms")
        print(f"  Latency p95      : {pass_fail(p95, 200, 'ms')}")
        return {"avg_ms": avg, "p95_ms": p95, "received": len(received)}
    else:
        print(f"  {yellow('No WS messages captured — check EventBus / alert handler wiring')}")
        return {}


# ─────────────────────────────────────────────────────────────────────────────
#   SUMMARY TABLE
# ─────────────────────────────────────────────────────────────────────────────
def _summary(results: dict):
    print(f"\n{bold('=' * 60)}")
    print(bold(f"  {'PERFORMANCE SUMMARY':^58}"))
    print(bold('=' * 60))

    targets = [
        ("Throughput (rps)",    results.get("throughput", {}).get("rps", 0),        1000,  False, " rps"),
        ("Latency p95 (ms)",    results.get("throughput", {}).get("p95_ms", 9999),   500,  True,  "ms"),
        ("Latency p99 (ms)",    results.get("throughput", {}).get("p99_ms", 9999),  1000,  True,  "ms"),
        ("Sigma (ev/s)",        results.get("sigma", {}).get("events_sec", 0),     10000,  False, " ev/s"),
        ("Agent dispatch (ms)", results.get("agent", {}).get("dispatch_ms", 9999),  5000,  True,  "ms"),
        ("WS p95 latency (ms)", results.get("ws", {}).get("p95_ms", 9999),          200,  True,  "ms"),
    ]
    passed = 0
    for label, val, target, lo, unit in targets:
        ok   = (val <= target) if lo else (val >= target)
        icon = green("PASS") if ok else red("FAIL")
        tf   = f"{val:.0f}{unit}"
        print(f"  {label:<28} {tf:>10}   [{icon}]  target: {target}{unit}")
        if ok:
            passed += 1

    print(f"\n  Passed: {passed}/{len(targets)}")
    print(bold('=' * 60) + "\n")


# ─────────────────────────────────────────────────────────────────────────────
#   MAIN
# ─────────────────────────────────────────────────────────────────────────────
async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--api",          default=_CFG["api_url"])
    parser.add_argument("--duration",     type=float, default=15.0,
                        help="Throughput test duration (s)")
    parser.add_argument("--concurrency",  type=int,   default=50)
    parser.add_argument("--target-rps",   type=int,   default=1000,
                        dest="target_rps")
    parser.add_argument("--report",       default="",
                        help="Save JSON results to file")
    parser.add_argument("--skip-llm",     action="store_true")
    parser.add_argument("--skip-ws",      action="store_true")
    args = parser.parse_args()

    _CFG["api_url"] = args.api

    print(f"\n{bold(cyan('SentinelAI — Performance Benchmark'))}")
    print(f"  API     : {_CFG['api_url']}")
    print(f"  Started : {datetime.now(timezone.utc).isoformat()}\n")

    # Connectivity
    try:
        async with httpx.AsyncClient(timeout=5.0) as c:
            r = await c.get(f"{_CFG['api_url']}/health/quick")
        if r.status_code != 200:
            print(red(f"API returned {r.status_code} — aborting")); sys.exit(1)
    except Exception as e:
        print(red(f"Cannot reach {API_URL}: {e}")); sys.exit(1)

    results = {}

    results["throughput"] = await bench_throughput(args.duration, args.concurrency)
    results["sigma"]      = await bench_sigma()
    if not args.skip_llm:
        results["llm"]    = await bench_llm()
    results["agent"]      = await bench_agent_response()
    if not args.skip_ws:
        results["ws"]     = await bench_websocket()

    _summary(results)

    if args.report:
        with open(args.report, "w") as f:
            json.dump(results, f, indent=2, default=str)
        print(f"  Results saved to {args.report}")

if __name__ == "__main__":
    asyncio.run(main())
